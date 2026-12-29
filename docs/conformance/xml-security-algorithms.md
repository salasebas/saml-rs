# XML Signature and XML Encryption algorithms

For both `IdentityProvider` and `ServiceProvider`, `AlgorithmPolicy` selects
signing and encryption algorithms. `XmlSignatureProfile` controls signature
verification. `XmlEncryptionPolicy` limits decryption.

HTTP-POST and SOAP use the XML-DSig `SignatureMethod`. HTTP-Redirect and
HTTP-POST-SimpleSign use `SigAlg`. Encryption covers `EncryptedAssertion`,
`EncryptedID`, `EncryptedAttribute`, and `NewEncryptedID`.

<a id="external-signing"></a>

With a crypto provider, `Credentials::rsa_sha256_signer` and
`Credentials::with_rsa_sha256_signer` delegate message signing to the caller.
The callback signs canonicalized `SignedInfo`
for XML or the binding-specific bytes for Redirect and SimpleSign. Core
§5.4, Bindings §3.4.4.1 and CS-01 §2.5 leave key storage to the signer.
The builder requires RSA-SHA256 and an RSA certificate of at least 2048
bits per XML Signature 1.1 §6.4.2. The crate checks each returned signature
against the certificate it publishes in metadata. With `with_peer_signing` or `signing_for_role`,
only RSA-SHA256 can match an external signer. The certificate supplies the
key size and the peer can select a different SHA-2 reference digest.

Normative text is [Conformance](https://docs.oasis-open.org/security/saml/v2.0/saml-conformance-2.0-os.pdf)
§4.1 and §4.2, which list the algorithms that a compliant implementation
`MUST` implement, and Core §5.4 and §6. In
[Approved Errata 05](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/),
E50 calls that list the minimal set and lets other algorithms be used, and
E81 replaces the Core §5.4.1 RSA-SHA1 sentence with the same permission.
Bindings §3.4.4.1 and the HTTP-POST-SimpleSign
[Committee Specification 01](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-binding-simplesign-cs-01.html)
(CS-01) §2.5 name the `SigAlg` methods.
[XML Signature 1.1](https://www.w3.org/TR/xmldsig-core1/) and XML Encryption
[1.0](https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/) and
[1.1](https://www.w3.org/TR/xmlenc-core1/) define the algorithms, and
[Exclusive XML Canonicalization 1.0](https://www.w3.org/TR/xml-exc-c14n/)
(Excl-C14N) defines the `InclusiveNamespaces` `PrefixList`. This record
claims neither operational mode. The [application owns transport](idp-sp-operational-modes.md#application-duties)
under Conformance §5, regardless of the XML crypto provider.

<a id="builds-without-a-crypto-provider"></a>

The statuses hold on builds with a crypto provider. A build without one
neither signs nor verifies, and neither encrypts nor decrypts. Its config
builders refuse a policy that needs a crypto provider.

## Support

Both roles sign, verify, encrypt, and decrypt. The identity provider
encrypts assertions for the service provider to decrypt. In single logout
and name identifier management, either role can encrypt identifiers for
its peer.

### XML Signature

| Feature | Section | Signer | Verifier |
| --- | --- | --- | --- |
| SHA-1 digest | Conformance §4.1 | [Partial](#signature-algorithms-by-build) | [Partial](#signature-algorithms-by-build) |
| HMAC-SHA1 | Conformance §4.1 | [Partial](#signature-algorithms-by-build) | [Partial](#signature-algorithms-by-build) |
| Canonical XML 1.0 without comments | Conformance §4.1 | Supported | Supported |
| Enveloped-signature transform | Conformance §4.1 | Supported | Supported |
| RSAwithSHA1 | Conformance §4.1 | [Partial](#signature-algorithms-by-build) | [Partial](#signature-algorithms-by-build) |
| DSAwithSHA1 | Conformance §4.1 | [Partial](#signature-algorithms-by-build) | [Partial](#signature-algorithms-by-build) |
| RSAwithSHA1 and DSAwithSHA1 as the `SigAlg` of HTTP-Redirect and HTTP-POST-SimpleSign | Bindings §3.4.4.1, CS-01 §2.5 | [Partial](#signature-algorithms-by-build) | [Partial](#signature-algorithms-by-build) |
| Exclusive canonicalization without comments, in `SignedInfo` and as a reference transform | Core §5.4.3, E83 | Supported | Supported |
| Exclusive canonicalization with comments, in `SignedInfo` and as a reference transform | Core §5.4.3, §5.4.4, E83 | [Partial](#exclusive-canonicalization-with-comments) | [Partial](#exclusive-canonicalization-with-comments) |
| `InclusiveNamespaces` `PrefixList` on an exclusive canonicalization reference transform | Excl-C14N §3, §4 | [Partial](#exclusive-canonicalization-prefixlist) | [Partial](#exclusive-canonicalization-prefixlist) |
| RSA-SHA256, RSA-SHA384, and RSA-SHA512 | E50 | Supported | Supported |
| ECDSA-SHA256, ECDSA-SHA384, and ECDSA-SHA512 | E50, RFC 9231 §2.3.6 | [Partial](#generation-by-provider) | Supported |
| Ed25519 | E50, RFC 9231 §2.3.12 | [Partial](#generation-by-provider) | [Partial](#provider-supported-set) |
| Other signature and digest algorithms | E50, E81 | [Partial](#generation-by-provider) | [Partial](#provider-supported-set) |
| Explicit `HMACOutputLength` on an HMAC `SignatureMethod` | XMLDSig 1.1 §4.4.2, §6.3.1 | Not supported | Supported |
| Reference transform lists outside the verifier's sequence of the enveloped-signature transform followed by at most one canonicalization transform | Core §5.4.4 | [Partial](#other-reference-transform-lists) | Not supported |
| A signature with more than one `Reference`, a `Reference` whose `URI` is not `#` followed by an ID, or a `ds:Object` | Core §5.4.2, §5.4.5, E91 | Not supported | Not supported |

### XML Encryption

| Feature | Section | Encrypter | Decrypter |
| --- | --- | --- | --- |
| AES-128-CBC and AES-256-CBC | Conformance §4.2 | Supported | Supported |
| Triple DES CBC | Conformance §4.2 | [Partial](#encryption-algorithms-by-provider) | [Partial](#encryption-algorithms-by-provider) |
| RSA-v1.5 key transport | Conformance §4.2 | [Partial](#encryption-algorithms-by-provider) | [Partial](#encryption-algorithms-by-provider) |
| RSA-OAEP-MGF1P key transport | Conformance §4.2 | [Partial](#encryption-algorithms-by-provider) | [Partial](#encryption-algorithms-by-provider) |
| AES-128-GCM and AES-256-GCM | E50, XML Encryption 1.1 §5.2.4 | Supported | Supported |
| XML Encryption 1.1 RSA-OAEP with a SHA-256, SHA-384, or SHA-512 digest and MGF1 | E50, XML Encryption 1.1 §5.5.2 | [Partial](#encryption-algorithms-by-provider) | [Partial](#encryption-algorithms-by-provider) |
| Other encryption algorithms | E50 | [Partial](#encryption-algorithms-by-provider) | [Partial](#encryption-algorithms-by-provider) |
| PBKDF2 key derivation | XML Encryption 1.1 §5.4.2 | Not supported | Not supported |
| `EncryptedKey` embedded in the `ds:KeyInfo` of `EncryptedData` | XML Encryption 1.0 §3.5.1, E43 | Supported | Supported |
| `ds:RetrievalMethod` that names an `EncryptedKey` inside the encrypted element | XML Encryption 1.0 §3.5.2, E43 | Not supported | Supported |
| `ds:RetrievalMethod` that names an `EncryptedKey` elsewhere in the message | XML Encryption 1.0 §3.5, E43 | Not supported | [Partial](#keys-in-authenticated-content) |
| Trying another key after a `ds:RetrievalMethod` resolves | XML Encryption 1.0 §3.5.2, E43 | — | Not supported |
| `ds:KeyName` that names an `EncryptedKey` by its `CarriedKeyName` | XML Encryption 1.0 §3.5, E43 | Not supported | Not supported |
| `EncryptedKey` beside `EncryptedData` without a `ds:RetrievalMethod` | E43 | Not supported | Not supported |
| `CipherReference` in place of `CipherValue` | XML Encryption 1.0 §3.3.1 | Not supported | Not supported |
| An error for `EncryptionMethod` content that its algorithm does not permit | XML Encryption 1.0 §3.2 | — | Not supported |
| Decrypt and replace, reading the decrypted element with the namespaces in scope at the encrypted element | Core §6.1, XML Encryption 1.1 §4.5.1, §4.5.2 | — | Supported |

## Partial support

### Signature algorithms by build

E50 requires implementation of the §4 minimums. Peers can agree on
additional algorithms without changing that requirement. For example,
the default RSA-SHA256 signature cannot satisfy a peer that requires
RSAwithSHA1. DSAwithSHA1 is recommended in §4.1 but mandatory for
HTTP-Redirect under Bindings §3.4.4.1.

- **Supported:** RustCrypto with `crypto-legacy-algorithms`, which the
  default build enables, signs and verifies every Conformance §4.1
  algorithm, the DSAwithSHA1 that it recommends, and both `SigAlg` methods of
  Bindings §3.4.4.1 and CS-01 §2.5.
- **Not supported:** the other builds lack what the table marks.
  `XmlSignatureProfile::StrictRsaSha2` refuses every SHA-1 algorithm on
  every build. That is verifier policy, not build capability.

| Algorithm | RustCrypto with `crypto-legacy-algorithms`, as in the default build | RustCrypto without `crypto-legacy-algorithms` | `crypto-aws-lc` | `crypto-fips` |
| --- | --- | --- | --- | --- |
| SHA-1 digest (Conformance §4.1) | Sign and verify | Sign and verify | Sign and verify | No |
| HMAC-SHA1 (Conformance §4.1) | Sign and verify | Sign and verify | Sign and verify | No |
| Canonical XML 1.0 without comments (Conformance §4.1) | Sign and verify | Sign and verify | Sign and verify | Sign and verify |
| Enveloped-signature transform (Conformance §4.1) | Sign and verify | Sign and verify | Sign and verify | Sign and verify |
| RSAwithSHA1 (Conformance §4.1) | Sign and verify | Sign and verify | Verify only | No |
| DSAwithSHA1 (Conformance §4.1, recommended) | Sign and verify | No | No | No |
| RSAwithSHA1 and DSAwithSHA1 as the `SigAlg` (Bindings §3.4.4.1) | Sign and verify | RSAwithSHA1 only | Verify RSAwithSHA1 only | No |

The [XMLSec logout request](../../tests/fixtures/PROVENANCE.md#rsa-sha1-logout-request)
uses RSAwithSHA1 with a SHA-256 reference digest. AWS-LC can verify it
with or without `crypto-legacy-algorithms`. Enabling that feature does
not let AWS-LC sign the request. RustCrypto can sign it in either build.

The CI `provider-matrix` job runs the tests on RustCrypto with
`crypto-legacy-algorithms`, `crypto-aws-lc`, and `crypto-fips`. RustCrypto
without `crypto-legacy-algorithms` is not in that job.

### Exclusive canonicalization with comments

- **Supported:** every `XmlSignatureProfile` verifies it in `SignedInfo` and
  as the reference transform. The signer writes it as the reference transform
  when `signed_reference_transforms` lists it as a
  `TransformAlgorithm::Custom` URI.
- **Not supported:** the signer canonicalizes `SignedInfo` without comments.
  The verifier refuses a `SignedInfo` that holds a comment, as
  [reference and coverage processing](#reference-and-coverage-processing)
  says. A `#` and ID reference drops comments in either form, as XMLDSig 1.1
  §4.4.3.3 says.

### Other reference transform lists

- **Supported:** on flows that use `AlgorithmPolicy::signed_reference_transforms`,
  the signer can write the enveloped-signature transform twice. The verifier
  rejects that list under every profile.
- **Not supported:** the configuration builders reject a nonempty list that
  does not start with the enveloped-signature transform. The signer cannot
  apply a transform that Bergshamra does not implement.

### Generation by provider

The signature method applies to embedded signatures and detached `SigAlg`
values on the bindings each flow supports. For example, a SimpleSign
response carries a detached signature and an embedded assertion signature.

- `AuthnRequest` uses HTTP-POST, HTTP-Redirect, HTTP-POST-SimpleSign, or HTTP-Artifact.
- Responses and assertions use HTTP-POST, HTTP-POST-SimpleSign, or artifact
  delivery.
- Logout messages use HTTP-POST, HTTP-Redirect, HTTP-POST-SimpleSign, or SOAP.

- **Supported:** every crypto provider signs ECDSA-SHA256 with a P-256 key,
  ECDSA-SHA384 with a P-384 key, and ECDSA-SHA512 with a P-521 key.
  RustCrypto and `crypto-aws-lc` sign with Ed25519. A
  `SignatureAlgorithm::Custom` URI signs when the provider supports it.
- **Not supported:** `crypto-fips` does not sign with Ed25519. Other curve
  and digest combinations depend on the crypto provider. By default the
  signature method selects SHA-1, SHA-256, SHA-384 or SHA-512 for the reference.
  [Peer selection](metadata-and-replay.md#signature-and-digest-preferences)
  chooses a SHA-2 digest independently for embedded RSA signatures.

| `SignatureMethod` or `SigAlg` | RustCrypto | `crypto-aws-lc` | `crypto-fips` |
| --- | --- | --- | --- |
| ECDSA-SHA256 | Yes | Yes | Yes |
| ECDSA-SHA384 | Yes | Yes | Yes |
| ECDSA-SHA512 | Yes | Yes | Yes |
| Ed25519 | Yes | Yes | No |

[Kantara saml2int 2.0](https://kantarainitiative.github.io/SAMLprofiles/saml2int.html)
SDP-ALG01 requires deployments that claim the profile to support
ECDSA-SHA256 and RSA-SHA256, and SDP-MD07 sets a 256-bit floor for their EC
public keys. The OASIS rules leave ECDSA and Ed25519 optional, and
[RFC 9231](https://www.rfc-editor.org/rfc/rfc9231.html#section-2.3) names
their URIs.

### Provider-supported set

The default `crypto-bergshamra` build enables RustCrypto,
`crypto-legacy-algorithms`, `crypto-post-quantum`, and `crypto-pkcs11`.
Rows marked Legacy require `crypto-legacy-algorithms`. Rows marked
Post-quantum require `crypto-post-quantum`.

- **Supported:** each build verifies the algorithms that the tables mark for
  it.
- **Not supported:** the build cannot verify a signature that uses the
  algorithm.
  An RSA key of 1024 to 2047 bits verifies only on
  RustCrypto with `crypto-legacy-algorithms`, for a message signature under
  `AllowWeakAlgorithms` and for typed metadata import under
  `RequireSignatureAllowingWeakAlgorithms`. On the other builds, those options
  skip such a certificate, as the default profile does. An RSA key shorter
  than 1024 bits verifies on no build.

| `SignatureMethod` | Default build | `crypto-aws-lc` | `crypto-fips` |
| --- | --- | --- | --- |
| RSA-SHA256, RSA-SHA384, RSA-SHA512 | Yes | Yes | Yes |
| RSA-SHA1 | Yes | Yes | No |
| RSA-SHA224 | Yes | No | No |
| RSA-PSS with SHA-256, SHA-384, or SHA-512 | Yes | Yes | Yes |
| RSA-PSS with SHA-1, SHA-224, or SHA-3 | Yes | No | No |
| ECDSA with SHA-256, SHA-384, or SHA-512 | Yes | Yes | Yes |
| ECDSA-SHA224 | Yes | P-521 key only | P-521 key only |
| ECDSA with SHA-1 or SHA-3 | Yes | No | No |
| EdDSA Ed25519 | Yes | Yes | No |
| HMAC-SHA224, HMAC-SHA256, HMAC-SHA384, HMAC-SHA512 | Yes | Yes | Yes |
| HMAC-SHA1 | Yes | Yes | No |
| DSA-SHA1, DSA-SHA256 | Legacy | No | No |
| RSA-MD5, RSA-RIPEMD160, ECDSA-RIPEMD160, HMAC-MD5, HMAC-RIPEMD160 | Legacy | No | No |
| ML-DSA-44, ML-DSA-65, ML-DSA-87, and the SLH-DSA-SHA2 parameter sets | Post-quantum | No | No |

See the [post-quantum signature assessment](https://github.com/salasebas/saml-rs/blob/main/docs/post-quantum-signatures.md)
for the tested SAML paths and peer limits.

No approved specification names an XML Signature identifier for ML-DSA or
SLH-DSA. Bergshamra accepts the ML-DSA identifiers of §3.3.15 and the
SLH-DSA-SHA2 identifiers of §3.3.16 of
[draft-eastlake-rfc9231bis-xmlsec-uris-11](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-11),
an individual Internet-Draft. They are in the
`http://www.w3.org/2026/08/xmldsig-more#` namespace. Bergshamra also accepts
the same names in the xmlsec namespace
`http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#`.

| `DigestMethod` | Default build | `crypto-aws-lc` | `crypto-fips` |
| --- | --- | --- | --- |
| SHA-224, SHA-256, SHA-384, SHA-512 | Yes | Yes | Yes |
| SHA-1 | Yes | Yes | No |
| SHA3-256, SHA3-384, SHA3-512 | Yes | Yes | No |
| SHA3-224 | Yes | No | No |
| MD5, RIPEMD-160 | Legacy | No | No |

### Exclusive canonicalization `PrefixList`

- **Supported:** the signer lists the prefixes of `xsi:type` values, and the
  verifier reads a `PrefixList` on any exclusive canonicalization reference
  transform.
- **Not supported:** a prefix that holds U+1680 OGHAM SPACE MARK, an XML name
  character that bergshamra reads as a separator. The signer refuses to
  sign such an element, and a peer's signature that lists such a prefix
  can fail to verify.

### Encryption algorithms by provider

Only RustCrypto with `crypto-legacy-algorithms` covers both §4.1 and §4.2
minimums. Without that feature RustCrypto still covers the mandatory
§4.1 set but loses Triple DES and RSA-v1.5. The
[SSO round trip](../../tests/conformance_algorithms.rs#L851)
exercises each §4.2 cipher with each key transport after the SP opts
into RSA-v1.5 decryption.

The [default build](#provider-supported-set) includes
`crypto-legacy-algorithms`, which cells marked Legacy require.
Unless a row or cell says otherwise, support covers encryption and decryption.

- **Supported:** RustCrypto with `crypto-legacy-algorithms` encrypts and
  decrypts all five Conformance §4.2 algorithms: Triple DES, AES-128,
  AES-256, RSA-v1.5, and RSA-OAEP-MGF1P.
- **Not supported:** `crypto-aws-lc` lacks Triple DES, and implements
  RSA-v1.5 only with `crypto-legacy-algorithms`. `crypto-fips` lacks Triple
  DES and RSA-v1.5, and refuses the SHA-1 digest and MGF1 of RSA-OAEP-MGF1P.
  RSA-v1.5 decryption also needs `Rsa15KeyTransportPolicy::AllowDecryption`.
  On RustCrypto, [key resolution](#key-resolution) can stop at another
  recipient's embedded RSA-v1.5 key.
  `CbcDecryptionPolicy::Reject` stops Triple DES, AES-128, AES-192, and
  AES-256 CBC decryption.

| Algorithm | RustCrypto | `crypto-aws-lc` | `crypto-fips` |
| --- | --- | --- | --- |
| AES-128-CBC, AES-256-CBC | Yes | Yes | Yes |
| AES-192-CBC, encrypted only with `DataEncryptionAlgorithm::Custom` | Yes | Yes | Yes |
| Triple DES CBC | Legacy | No | No |
| AES-128-GCM, AES-256-GCM | Yes | Yes | Yes |
| AES-192-GCM, encrypted only with `DataEncryptionAlgorithm::Custom` | Yes | Yes | Decrypt only |
| RSA-OAEP-MGF1P with its default SHA-1 digest | Yes | Yes | No |
| RSA-OAEP-MGF1P with a SHA-256, SHA-384, or SHA-512 `ds:DigestMethod`, decrypted only | Yes | No | No |
| XML Encryption 1.1 RSA-OAEP with SHA-256, SHA-384, or SHA-512 as both the digest and the MGF1 hash | Yes | Yes | Yes |
| XML Encryption 1.1 RSA-OAEP with different digest and MGF1 hashes. Encryption takes MGF1 with SHA-256, SHA-384, or SHA-512 | Yes | No | No |
| XML Encryption 1.1 RSA-OAEP with SHA-1 as both the digest and the MGF1 hash, encrypted only with `KeyEncryptionAlgorithm::Custom` | Yes | Yes | No |
| RSA-v1.5 | Legacy | Legacy | No |

## Rules

### Signer and verifier: `AlgorithmPolicy`, `XmlSignatureProfile`

Code: `src/crypto/sign.rs`, `src/crypto/verify.rs`, `src/binding/signing.rs`, `src/flow/detached.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Sign and verify with the SHA-1 digest, which the SHA-1 signature algorithms select | Mandatory | Conformance §4.1 | `SignatureAlgorithm::RsaSha1`, `DsaSha1`, `HmacSha1` |
| Sign and verify RSAwithSHA1 | Mandatory | Conformance §4.1 | `SignatureAlgorithm::RsaSha1` |
| Sign and verify DSAwithSHA1 with a DSA key, and a DSA certificate in the peer's metadata | Recommended | Conformance §4.1 | `SignatureAlgorithm::DsaSha1` |
| Support RSAwithSHA1 and DSAwithSHA1 as the `SigAlg` on HTTP-Redirect and HTTP-POST-SimpleSign | Mandatory | Bindings §3.4.4.1, CS-01 §2.5 | `SignatureAlgorithm::RsaSha1`, `DsaSha1` |
| Sign and verify messages with HMAC-SHA1 and a shared secret that the peers configure out of band | Mandatory | Conformance §4.1 | `SignatureAlgorithm::HmacSha1`, `Credentials::with_hmac_secret`, `IdpDescriptor::with_hmac_secret`, `SpDescriptor::with_hmac_secret` |
| Sign and verify Canonical XML 1.0 without comments as a reference transform. Verification accepts it on `SignedInfo` and on a reference under `ExcludeWeakAlgorithms` and `AllowWeakAlgorithms` | Mandatory | Conformance §4.1 | `TransformAlgorithm::CanonicalXml` in `signed_reference_transforms` |
| Sign and verify with the enveloped-signature transform | Mandatory | Conformance §4.1 | `TransformAlgorithm::EnvelopedSignature`, the first default transform |

### Signer: `AlgorithmPolicy`

Code: `src/crypto/sign.rs`, `src/binding/signed_message.rs`, `src/binding/signing.rs`, `src/config/policies.rs`, `src/config/algorithms.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Canonicalize `SignedInfo` with exclusive canonicalization, which Core §5.4.3 recommends with or without comments. The signer writes the form without comments | Recommended | Core §5.4.3, E83 | Always |
| Sign with the enveloped-signature and exclusive canonicalization reference transforms by default. The setting covers HTTP-POST `AuthnRequest` signatures, responses from `respond_sso` and `initiate_sso`, and HTTP-POST logout messages | Recommended | Core §5.4.3, §5.4.4 | `AlgorithmPolicy::signed_reference_transforms` |
| Sign with RSA-SHA256, RSA-SHA384, or RSA-SHA512 | Optional | E50 | `SignatureAlgorithm::RsaSha256` (default), `RsaSha384`, `RsaSha512` |
| Sign with ECDSA-SHA256, ECDSA-SHA384, or ECDSA-SHA512 and an EC key | Optional | E50, E81, RFC 9231 §2.3.6 | `SignatureAlgorithm::EcdsaSha256`, `EcdsaSha384`, `EcdsaSha512` |
| Sign with Ed25519 and an Ed25519 key | Optional | E50, E81, RFC 9231 §2.3.12 | `SignatureAlgorithm::Ed25519` |
| Sign embedded and detached messages with a custom signature URI the provider supports | Optional | E50, E81 | `SignatureAlgorithm::Custom` |

#### Signature shape

These rules apply to every embedded signature that the identity provider and
the service provider generate.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Write `ID` on the signed element, and reference it with one `ds:Reference` whose `URI` is `#` followed by that `ID` | Mandatory | Core §5.4.2 | Always |
| Write one `SignedInfo` with one `CanonicalizationMethod`, one `SignatureMethod`, and one `Reference` with one `DigestMethod` | Mandatory | XMLDSig §4, Core §5.4.2 | Always |
| Put the signature inside the element it signs, as an enveloped signature | Mandatory | Core §5.4.1 | Always |
| Put `ds:Signature` immediately after `Issuer`. In a request or response without an `Issuer`, put the signature first | Mandatory | Core §1.1, `RequestAbstractType`, `StatusResponseType`, `AssertionType` | Always |
| Write no `ds:Object` | Recommended | Core §5.4.5, E91 | Always |
| Write `KeyInfo` with the signing certificate as `X509Certificate`, and leave `KeyInfo` out of an HMAC signature | Optional | Core §5.4.6, E91 | Always |
| Write the enveloped-signature transform in every embedded signature. The only transform parameter the signer writes is an exclusive canonicalization `PrefixList`, which takes nothing out of the digest, so no other transform can take the signature out of its own digest | Mandatory | Core §5.4.1, XMLDSig §6.6.4 | Always |

<a id="inbound-xml-signature-verification"></a>

### Verifier: `XmlSignatureProfile`, `MetadataTrustPolicy`

Code: `src/crypto/verify.rs`, `src/crypto/verify/processing.rs`, `src/crypto/signature_profile.rs`, `src/flow/embedded.rs`, `src/flow/detached.rs`, `src/crypto/sign.rs`, `src/config/metadata_trust.rs`

The provider must support `SignatureMethod` and `DigestMethod`, the peer's
key must verify the signature, and `XmlSignatureProfile` must allow both
methods. The `xml_signatures` field of `SpValidationPolicy` and
`IdpValidationPolicy` defaults to `ExcludeWeakAlgorithms`. That profile
permits SHA-1 digests and RSAwithSHA1 when the provider supports them.

Both roles verify embedded signatures on logout, SOAP artifact resolution
and SOAP name identifier mapping messages.
The service provider also verifies them on `Response` and
`Assertion`. The identity provider verifies them on `AuthnRequest` and
SOAP name identifier management messages.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Allow additional provider-supported algorithms in an embedded signature and in a detached `SigAlg` signature on HTTP-Redirect and HTTP-POST-SimpleSign. `ExcludeWeakAlgorithms` leaves out the [weak algorithms and keys](#weak-algorithms-and-keys), and `AllowWeakAlgorithms` accepts the provider-supported set | Optional | E50 | `XmlSignatureProfile::ExcludeWeakAlgorithms`, `AllowWeakAlgorithms` |
| Allow additional provider-supported algorithms in a pinned metadata signature. `RequireSignatureAllowingWeakAlgorithms` accepts the provider-supported set, and the other policies leave out the weak algorithms and keys | Optional | E50, E81 | `MetadataTrustPolicy` variants. See [weak algorithms and keys](#weak-algorithms-and-keys) |
| Reject a signature with a `ds:Object` child | Recommended | Core §5.4.5, E91 | Always |
| Reject a signature whose reference has a transform other than the enveloped-signature transform and a canonicalization transform | Optional | Core §5.4.4 | Always |
| Accept a transform outside the Core §5.4.4 list only when it excludes no content of the SAML message: inclusive Canonical XML 1.0 or 1.1, with or without comments | Mandatory | Core §5.4.4 | `XmlSignatureProfile::ExcludeWeakAlgorithms`, `AllowWeakAlgorithms` |

#### HMAC truncation

These rules apply when the identity provider or the service provider verifies
an enveloped HMAC XML signature with a configured peer secret, under every
profile that allows the algorithm. Omitting `ds:HMACOutputLength` requests
the full MAC. Detached signatures use a separate verifier and have no such
parameter.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Reject an explicit `ds:HMACOutputLength` that is not a multiple of 8 bits | Mandatory | XMLDSig 1.1 §6.3.1 | Always |
| Reject an explicit `ds:HMACOutputLength` below half the hash output length or below 80 bits. This requires 192 bits for HMAC-SHA384 and 256 bits for HMAC-SHA512 | Mandatory | XMLDSig 1.1 §4.4.2, §6.3.1 | Always |

### Encrypter and decrypter: `AlgorithmPolicy`, `XmlEncryptionPolicy`

Code: `src/crypto/enc/encrypt.rs`, `src/crypto/enc/decrypt.rs`

Core §6.1 provides SAML encryption through XML Encryption 1.0, and
Conformance §4.2 takes its mandatory algorithms from that specification. An
XML Encryption 1.0 rule for an encryptor or a decryptor applies to each
`EncryptedData` and `EncryptedKey` that `EncryptedElementType` admits, unless
a SAML rule narrows it.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Encrypt and decrypt with AES-128 and AES-256 block encryption | Mandatory | Conformance §4.2 | `DataEncryptionAlgorithm::Aes128Cbc`, `Aes256Cbc`, and `CbcDecryptionPolicy::AllowDecryption`, the default, to decrypt |
| Encrypt and decrypt with Triple DES block encryption | Mandatory | Conformance §4.2 | `DataEncryptionAlgorithm::TripleDesCbc`, and `CbcDecryptionPolicy::AllowDecryption`, the default, to decrypt |
| Encrypt and decrypt with RSA-OAEP-MGF1P key transport | Mandatory | Conformance §4.2 | `KeyEncryptionAlgorithm::RsaOaepMgf1p` (default except on FIPS) |
| Encrypt and decrypt with RSA-v1.5 key transport | Mandatory | Conformance §4.2 | `KeyEncryptionAlgorithm::Rsa15`, and `Rsa15KeyTransportPolicy::AllowDecryption` to decrypt |
| Encrypt and decrypt with AES-128-GCM and AES-256-GCM. Forward a custom URI to the provider | Optional | E50, XML Encryption 1.1 §5.2.4 | `DataEncryptionAlgorithm::Aes128Gcm`, `Aes256Gcm`, `Custom` |

Each flow record holds the integrity rules that decide whether an entity
decrypts what it receives:
[service provider SSO acceptance](web-browser-sso-acceptance.md#service-provider),
the requested `Subject` in
[identity provider SSO acceptance](web-browser-sso-acceptance.md#identity-provider),
[single logout](single-logout.md#encrypted-principal-identifier), and
[name identifier management](name-id-management.md#encryptedid-and-newencryptedid).

### Encrypter: `AlgorithmPolicy`

Code: `src/crypto/enc/encrypt.rs`

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Embed the `EncryptedKey` in the `ds:KeyInfo` of `EncryptedData` | Recommended | XML Encryption 1.0 §3.5.1, E43 | Always |
| Write `ds:DigestMethod` under the key's RSA-OAEP `EncryptionMethod`. Without selected parameters, it names the SHA-1 default | Recommended | XML Encryption 1.1 §5.5.2 | Always |
| Select the RSA-OAEP digest and MGF1 hash, and write the hash as `xenc11:MGF` | Optional | E50, XML Encryption 1.1 §5.5.2 | `KeyEncryptionAlgorithm::RsaOaep { digest, mgf }` |
| Write no `xenc11:MGF` under RSA-OAEP-MGF1P | Mandatory | XML Encryption 1.1 §5.5.2 | Always |

### Decrypter: `XmlEncryptionPolicy`

Code: `src/crypto/enc/decrypt.rs`, `src/xml/fragment.rs`

#### Key resolution

An entity finds the key of each encrypted element it receives as follows. It
tries its configured decryption keys in order, and with each one the embedded
`EncryptedKey` elements in document order.

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Decrypt with an `EncryptedKey` embedded in the `ds:KeyInfo` of `EncryptedData` | Mandatory | XML Encryption 1.0 §3.5, §3.5.1 | Always |
| With several embedded `EncryptedKey` elements, use the first one the entity can decrypt | Recommended | E43 | Except when an earlier RSA-v1.5 key for another recipient stops the search on RustCrypto |
| Resolve a `ds:RetrievalMethod` of type `EncryptedKey` whose same-document reference names an `EncryptedKey` inside the encrypted element, such as a sibling of `EncryptedData` | Mandatory | XML Encryption 1.0 §3.5, §3.5.2, E43 | Always |
| Resolve a [key outside the encrypted element](#keys-in-authenticated-content) within authenticated content | Mandatory | XML Encryption 1.0 §3.5, §3.5.2, E43 | Login, logout, and name identifier management |

With `Rsa15KeyTransportPolicy::AllowDecryption`, RustCrypto's implicit rejection
can return synthetic key bytes for another recipient's RSA-v1.5 `EncryptedKey`.
Bergshamra then tries to decrypt the data with those bytes. If that fails,
it skips the remaining embedded keys for the current decryption key.

#### Decrypted content

| Rule | Level | Section | Option |
| --- | --- | --- | --- |
| Replace each `EncryptedAssertion`, `EncryptedID`, `NewEncryptedID`, and `EncryptedAttribute` with its decrypted element, read with the namespaces in scope at the encrypted element. The decrypted element declares each binding that the encrypted element changes from its parent, including `xmlns=""`, unless it declares that prefix itself | Optional | Core §6.1, XML Encryption 1.1 §4.5.1, §4.5.2 | Always |
| Read decrypted content as UTF-8, whatever encoding a namespace declaration or an attribute names | Mandatory | XML Encryption 1.0 §4.2 | Except the [content that the decrypter refuses](#decrypter-xmlencryptionpolicy-1) |

A declaration that the decrypted element takes from its encrypted element
supplies no attribute value. [XML input](xml-input.md#xml-processor-received-messages-soap-envelopes-and-metadata)
keeps that rule for every received message.

## Library policies

### Signer and verifier: `HmacSecret::try_new`

Code: `src/config/credentials.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject an HMAC secret shorter than 20 bytes. It is configuration and does not reject a message | RFC 2104 §3 discourages a key shorter than the hash output, which is 20 bytes for SHA-1. | RFC 2104 §3 | Always |

### Signer: `AlgorithmPolicy`, `SpConfigBuilder::build`, `IdpConfigBuilder::build`

Code: `src/config/algorithms.rs`, `src/crypto/sign.rs`, `src/binding/signed_message.rs`, `src/api/idp.rs`, `src/entity.rs`, `src/crypto/keys.rs`, `src/config/builders.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Sign with RSA-SHA256 and a SHA-256 reference digest by default | saml2int SDP-ALG01 lists RSA-SHA256, every crypto provider signs it, and it needs neither SHA-1 nor an EC key. | E50, saml2int SDP-ALG01 | `AlgorithmPolicy::default()` |
| Generate a SHA-1 signature (RSAwithSHA1, DSAwithSHA1, HMAC-SHA1) only when the caller selects it | Conformance §4.1 requires SHA-1 to be implemented, not used, and saml2int SDP-ALG01 calls SHA-1 weakening. | Conformance §4.1, E50 | `SignatureAlgorithm::RsaSha1`, `DsaSha1`, `HmacSha1` |
| Use SHA-256 for the reference digest of an embedded signature outside the built-in digest mapping | SHA-256 is the existing reference digest default and works independently of the signature method. | XMLDSig §4.4.2, §4.4.3.5 | ECDSA, Ed25519, and unmapped `Custom` methods |
| Sign `start_sso_artifact`, `respond_sso_artifact`, `initiate_sso_artifact`, the SOAP `ArtifactResolve` and `ArtifactResponse`, SOAP logout messages, and SOAP name identifier management messages with the enveloped-signature and exclusive canonicalization transforms only | Canonical XML would put the SOAP envelope's namespace declarations into the digest of a verifier that checks in place. | — | Always |
| Name the prefix of each `xsi:type` value in the signed element in the `InclusiveNamespaces` `PrefixList` of each exclusive canonicalization transform, and `#default` for an unprefixed value. Write no `InclusiveNamespaces` when the signed element has no `xsi:type` value | Exclusive canonicalization signs a declaration only where a name uses its prefix, so anyone who holds the message could otherwise rebind the prefix of a signed type and keep the signature valid. | Core §5.4.3, Excl-C14N §1.3 | Always |
| Refuse to sign with exclusive canonicalization an element with an `xsi:type` prefix that holds U+1680 OGHAM SPACE MARK, an XML name character | Bergshamra splits a `PrefixList` at Unicode whitespace, so it would leave that prefix's declarations out of the digest that the list claims to cover. | Excl-C14N §4 | Always |
| Reject a non-empty `signed_reference_transforms` that does not start with the enveloped-signature transform, in the SP and IdP config builders | The signer fails on that transform after a canonicalization transform, so the builders refuse the order before the first message. | XMLDSig §6.6.4 | Always |
| Reject a non-HMAC method, `Custom` included, that needs a key of another family than the signing key, such as RSA-SHA256 with an EC key, in the SP and IdP config builders | No build signs with that key and method, and `build()` already loads the certificate, so it reports the mistake at startup instead of at the first signed message, such as every SSO response after a key rotation. | — | Always |
| Reject `SignatureAlgorithm::Ed25519` on `crypto-fips` in the SP and IdP config builders | No released version has this variant, so the refusal breaks no existing configuration and reports the mistake when the config is built instead of at the first signed message. | — | Always |
| Accept a method that the crypto provider does not recognize or does not sign with, such as a mistyped `Custom` URI or RSA-SHA1 on `crypto-aws-lc`. The first signed message fails when it is created | Released versions build these configurations. | — | PEM and HMAC credentials |
| Require the RSA-SHA256 method and an RSA certificate of at least 2048 bits for external signing. Verify each signature before sending | The callback accepts only the bytes to sign, so the method must be fixed. The private key stays outside the crate and can change after configuration. | XMLDSig §6.4.2 | `Credentials::rsa_sha256_signer`, `Credentials::with_rsa_sha256_signer` |

The signer collects prefixes only from `xsi:type` values. In caller XML
such as `StartSso::extension`, a QName in text or another attribute value
does not by itself protect its declaration. The digest includes that
declaration if `xsi:type` uses the prefix or if the containing element
uses it in its own name or an attribute name.

[OpenSAML Java 5.2.3](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.2.3/opensaml-saml-api/src/main/java/org/opensaml/saml/common/SAMLObjectContentReference.java#L157-L170)
builds its `PrefixList` from the QName values that its object model knows, and
[ruby-saml 1.18.1](https://github.com/SAML-Toolkits/ruby-saml/blob/v1.18.1/lib/xml_security.rb#L122)
writes the fixed list `#default samlp saml ds xs xsi md`.

### Verifier: `XmlSignatureProfile`, `MetadataTrustPolicy`

Code: `src/crypto/signature_profile.rs`, `src/crypto/verify.rs`, `src/crypto/verify/processing.rs`, `src/crypto/response_root.rs`, `src/flow/embedded.rs`, `src/flow/detached.rs`, `src/crypto/sign.rs`, `src/soap.rs`, `src/config/metadata_trust.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Accept an embedded signature only with RSA-SHA256, RSA-SHA384, or RSA-SHA512, a SHA-256, SHA-384, or SHA-512 digest, and exclusive canonicalization, with or without comments, in `SignedInfo` and in any explicit canonicalization transform on the reference | A caller whose peers all sign this way refuses SHA-1, which saml2int SDP-ALG01 calls weakening, every method outside RSA-SHA2, and the canonicalization forms that Core §5.4.3 and §5.4.4 do not ask of a signer. | Core §5.4.3, §5.4.4, E50 | `XmlSignatureProfile::StrictRsaSha2` |
| Accept a detached `SigAlg` only when it is RSA-SHA256, RSA-SHA384, or RSA-SHA512, and reject another before verifying the signature. This profile omits both SHA-1 algorithms required by those bindings | A caller who selects the strict profile as hardening gets the same RSA-SHA2 restriction on HTTP-Redirect and HTTP-POST-SimpleSign as on an embedded signature, so a detached RSA-SHA1 signature is refused there too. | Bindings §3.4.4.1, CS-01 §2.5 | `XmlSignatureProfile::StrictRsaSha2` |
| Reject an explicit `ds:HMACOutputLength` below 160 bits, where the [HMAC truncation](#hmac-truncation) rules apply | A lower floor would let a peer choose a shorter tag and reduce the number of bits an attacker must guess for an accepted signature. | XMLDSig 1.1 §6.3.1 | Always |

#### Verification keys

These policies apply to every profile and to both roles.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Verify a certificate-backed message signature with the peer descriptor's [signing keys](metadata-and-replay.md#metadata-consumer-keys), ignoring their certificates' chain, validity period, and revocation. HMAC uses the shared secret | Accepted metadata is the trust decision, as in the explicit-key model of Metadata IOP §2.6.1, which forbids path validation of those keys. | Metadata IOP §2.6.1 | Always |
| Verify a metadata signature with the key of a caller-pinned certificate, not with the HMAC secret, and without checking the certificate's chain, validity period, or revocation | The caller's pin is the trust decision, and the crate makes no PKI claim about the pinned certificate. | Metadata IOP §2.3 | Always |

#### Reference and coverage processing

These policies cover embedded signatures in typed flows. Both
`RequestAbstractType` and `StatusResponseType` allow optional `ds:Signature`
and `samlp:Extensions` children. Since `ExtensionsType` allows elements in
other namespaces with lax processing, signatures can also appear there.

A processed signature is one the verifier checks. Unless a row specifies a
verified signature, the verifier applies its checks to all processed
signatures before cryptographic verification. The same applies to the
`ds:Object` and transform rules above.

- For received non-SOAP messages, it checks every `ds:Signature`.
- For SOAP, it checks the body message's own signature. The
  [attribute requester](attribute-query.md#verify-a-signed-reply) also
  checks the direct signature on the returned assertion.
- For signed metadata, it checks the root signature and any member
  signatures that `MetadataAggregate` checks.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject a document if the same non-empty value occurs twice among attributes with local name `ID` or `AssertionID`, even if no reference names it. See [SOAP body signatures](#soap-body-signatures) for the SOAP scope | A shared identifier can make a reference target ambiguous. | Core §1.3.4, §5.4.2 | Always |
| For a protocol response root, reject an `Assertion` or `Signature` anywhere under `Assertion/Subject/SubjectConfirmation/SubjectConfirmationData` relative to the root. Match each step by local name in any namespace | A signed assertion inside confirmation data could be mistaken for the assertion the service provider consumes. | Core §2.4.1.2, `SubjectConfirmationDataType` | Always |
| Process at most 16 signatures per metadata document or per message across all verification passes, including checks after decryption, and 64 elements per `SignedInfo`, including itself | The verifier computes reference digests before it authenticates the message and canonicalizes each `SignedInfo` in memory. Checking a signature twice incurs the work twice. | XMLDSig 1.1 §3.2 | Always |
| Limit combined canonicalization work to 32 units per document element | A reference can cover the entire document. Each pass costs one unit per element plus one per listed prefix per element. Inclusive passes also charge one unit per in-scope namespace binding at each element and one per full KiB of binding names across the document. | XMLDSig 1.1 §3.2.1 | Always |
| Reject a reference outside the input document in every processed signature, including an optional signature outside the SAML candidate positions, before resolving references or executing transforms | Core §5.4.2 binds a signer, not a receiver, and the dependency would resolve local files. | Core §5.4.2 | Always |
| Check the reference transforms of each processed signature before processing, even an invalid or unrelated one, and allow only the enveloped-signature transform followed by at most one canonicalization transform that the profile allows | The dependency runs transforms before it verifies `SignatureValue`, so the check keeps unauthenticated input from running XPath, XSLT, or a chain of transforms. | Core §5.4.4 | Always |
| Reject a processed signature with more than one `Reference`, or with a `Reference` whose `URI` is not `#` followed by an ID, such as an empty `URI` or an XPointer | A second, whole-document, or XPointer reference does not name the one element the signature is for, and the dependency digests each reference before it verifies `SignatureValue`. | Core §5.4.2 | Always |
| Reject a processed signature with more than one `SignedInfo`, `SignatureValue`, `KeyInfo`, `CanonicalizationMethod`, `SignatureMethod`, `HMACOutputLength`, `Transforms`, `DigestMethod`, or `DigestValue` | The XML-DSig schema allows each of these once, and refusing a repeat keeps every check of the crate on the child that the dependency digests and verifies. | XMLDSig 1.1 §4 | Always |
| Reject a processed signature whose `SignedInfo` holds a comment and whose `CanonicalizationMethod` keeps comments | The dependency canonicalizes `SignedInfo` without comments, so it would leave such a comment unauthenticated and fail a signer that included it. | XMLDSig 1.1 §4.4.1 | Always |
| Reject a verified signature over the accepted content when its reference does not resolve to the element that contains the signature | The verifier then checks the position of the signed element as well as its ID, so a signature counts only for the element it envelops. | Core §5.4.1 | Always |
| Count a signature as verified only when it covers the accepted content. Assertion-bearing protocol responses keep their direct-Assertion coverage and extraction rules. Other documents require root coverage, and a signature over a different sibling object is insufficient | A verification success is an API contract that the accepted content is covered. | — | Always |
| Count a same-document reference as covering an element only when the verifier resolved it to that element and its fragment equals the element's unqualified `ID`, or its unqualified `AssertionID` when it has no `ID`. A reference resolved through a prefixed attribute named `ID` covers nothing | The dependency matches `ID` by local name in any namespace, so the verifier can resolve a prefixed `ID` that the SAML reader ignores. | Core §5.4.2 | Always |

[OpenSAML 5.1.3](https://codeberg.org/Shibboleth/java-opensaml/src/tag/5.1.3/opensaml-saml-impl/src/main/java/org/opensaml/saml/security/impl/SAMLSignatureProfileValidator.java#L70-L92),
[cpp-opensaml 3.3.1](https://codeberg.org/Shibboleth/cpp-opensaml/src/tag/3.3.1/saml/signature/SignatureProfileValidator.cpp#L64-L128),
and [PySAML2 7.5.2](https://github.com/IdentityPython/pysaml2/blob/v7.5.2/src/saml2/sigver.py#L1422-L1499)
check, before the cryptographic check, that a signature has one reference,
at most two transforms including the enveloped-signature transform, and no
`ds:Object`. The reference names the signature's parent by its ID, or in
both OpenSAML versions it can also have an empty `URI`.

Profiles §4.1.4.5 requires a signature on each HTTP-POST browser SSO
assertion or on its `Response`. The identity provider's rule is in
[Identity provider Response](web-browser-sso-generation.md#identity-provider-response),
and the service provider's rule is in
[Service provider](web-browser-sso-acceptance.md#service-provider).

#### SOAP body signatures

This policy applies under every `XmlSignatureProfile` to SOAP artifact
resolution, SOAP single logout and SOAP name identifier mapping for both
roles. It also applies to SOAP name identifier management at the IdP.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Verify a present body-message signature only when, with the SOAP `Header` set aside, it is the message's one direct `ds:Signature` and the first in the document, with one `SignedInfo` and one `Reference` to the message `ID` | The receiver binds the one signature it verifies to the SAML message it reads, and Core §5.4.2 binds only the signer. | Core §5.4, §5.4.2 | Always |
| For a signed body message, apply the [duplicate identifier check](#reference-and-coverage-processing) to the whole envelope except the `Header`, including elements after the `Body`. Check every attribute with local name `ID` or `AssertionID` | The verifier indexes all matching attributes regardless of namespace or order. | Core §5.4.2 | Always |

#### Weak algorithms and keys

`ExcludeWeakAlgorithms` and `StrictRsaSha2` apply these policies to the
signatures they cover, and signed metadata import applies them under
`RequireSignature`, `RequireRegistrationAuthoritySignature`, and
`RequireSignatureAllowingInclusiveCanonicalization`.
`XmlSignatureProfile::AllowWeakAlgorithms` and
`MetadataTrustPolicy::RequireSignatureAllowingWeakAlgorithms` re-allow what
these policies exclude where the build verifies it, as the
[provider-supported set](#provider-supported-set) shows.

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Reject an embedded signature that authenticates accepted content, a detached `SigAlg`, or a verified metadata signature that uses RSA-MD5, HMAC-MD5, or the MD5 digest | XMLDSig 1.1 §6.2 says MD5 `SHOULD NOT` be used in `DigestMethod` because collisions have been demonstrated for it, and no OASIS rule has a receiver reject it. | XMLDSig 1.1 §6.2 | `AllowWeakAlgorithms` for messages, `RequireSignatureAllowingWeakAlgorithms` for metadata |
| Reject the same for RSA-RIPEMD160, ECDSA-RIPEMD160, HMAC-RIPEMD160, and the RIPEMD-160 digest | Its 160-bit output has the same 80-bit generic collision bound as SHA-1, and only the Conformance §4.1 requirement keeps SHA-1 accepted. | Conformance §4.1, E50 | `AllowWeakAlgorithms` for messages, `RequireSignatureAllowingWeakAlgorithms` for metadata |
| Do not verify with an RSA key shorter than 2048 bits. Skip the certificate, so a message only that key could verify is rejected | XMLDSig 1.1 §6.4.2 requires a signer to use at least 2048 bits and makes verifying a key of 1024 bits or less from a legacy signer a `MAY`, so the crate verifies a shorter key only when the caller selects it. Only the [legacy RustCrypto build](#provider-supported-set) can verify one, so the default is the same on every build. | XMLDSig 1.1 §6.4.2 | `AllowWeakAlgorithms` for messages, `RequireSignatureAllowingWeakAlgorithms` for metadata |
| Apply no 2048-bit floor to a DSA key, so a 1024-bit one verifies | XMLDSig 1.1 §6.4.1 gives DSAwithSHA1 a 1024-bit key. Bindings §3.4.4.1 requires DSAwithSHA1 as a `SigAlg` and Conformance §4.1 recommends it, so a 2048-bit floor on DSA keys would refuse its standard form. | Bindings §3.4.4.1, Conformance §4.1, XMLDSig 1.1 §6.4.1 | `StrictRsaSha2` refuses every DSA signature on a message. Always for metadata |

Pinned metadata keys have the same RSA floor for a separate
[trust-root reason](metadata-and-replay.md#metadata-trust). Under
`AllowWeakAlgorithms`, an invalid Response or Assertion signature still makes
the service provider reject the browser SSO response (Profiles §4.1.4.3).

### Encrypter: `AlgorithmPolicy`

Code: `src/config/algorithms.rs`, `src/config/encryption.rs`, `src/crypto/enc/encrypt.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Encrypt with AES-256-CBC unless the caller selects another data-encryption algorithm | Every peer must decrypt AES-CBC under Conformance §4.2 but not AES-GCM, and peer method checks can restrict eligible keys without changing the configured cipher. | Conformance §4.2, E50, XML Encryption 1.1 §5.1.1 | `AlgorithmPolicy::data_encryption` |
| Encrypt with XML Encryption 1.1 RSA-OAEP, SHA-256, and MGF1 with SHA-256 by default on FIPS | The FIPS provider refuses SHA-1 in RSA-OAEP, and SHA-256 with MGF1-SHA-256 is the smallest digest pair it encrypts with. | Conformance §4.2, E50 | `KeyEncryptionAlgorithm::RsaOaep` (FIPS default) |
| Generate Triple DES and RSA-v1.5 only when the caller selects them | Every peer must also decrypt AES and RSA-OAEP, and XML Encryption 1.1 §5.5.1 recommends RSA-OAEP for AES keys and calls implementing RSA-v1.5 `NOT RECOMMENDED`. | Conformance §4.2, XML Encryption 1.1 §5.1.1, §5.5.1 | `DataEncryptionAlgorithm::TripleDesCbc`, `KeyEncryptionAlgorithm::Rsa15` |
| Reject `KeyEncryptionAlgorithm::RsaOaep` parameters that the crypto provider does not encrypt with, in the SP and IdP config builders | No released version builds these parameters, so the refusal breaks no existing configuration and reports the mistake when the config is built instead of at the first message that encrypts. | XML Encryption 1.1 §5.5.2 | Always |
| Accept every other data-encryption or key-transport algorithm that the crypto provider cannot encrypt with, such as Triple DES on `crypto-aws-lc`, RSA-v1.5 without `crypto-legacy-algorithms`, SHA-1 RSA-OAEP or AES-192-GCM on `crypto-fips`, or an unknown `Custom` URI. The first message that encrypts fails when it is created | Released versions build these configurations, and an entity configured this way still completes the flows that encrypt nothing, such as SSO at the service provider and an identity provider response with plaintext assertions. | — | Always |

### Decrypter: `XmlEncryptionPolicy`

Code: `src/crypto/enc/decrypt.rs`, `src/crypto/enc/decrypt/content.rs`, `src/crypto/enc/work.rs`

| Policy | Reason | Section | Option |
| --- | --- | --- | --- |
| Decrypt RSA-v1.5 only when allowed. Otherwise reject an `EncryptionMethod` that names it before any key is decrypted | RSA-v1.5 is open to Bleichenbacher's chosen-ciphertext attack, and no OASIS rule rejects it, because SAML V2.0 cites XML Encryption 1.0, whose §5.1 requires RSA-v1.5. | XML Encryption 1.1 §6.1.2, §6.1.3 | `XmlEncryptionPolicy::rsa15_key_transport`, `Rsa15KeyTransportPolicy::AllowDecryption` |
| Refuse an `EncryptedData` or `EncryptedKey` that holds a `CipherReference`, wherever it points, before any key is decrypted | A `CipherReference` can name ciphertext outside the assertion signature (XMLDSig 1.1 §8.1.1), so a relaying party could replace it under a verified signature. No SAML text or E43 example uses it, and OpenSAML Java 5.3.0 and xmltooling 3.3.1 refuse it. | XML Encryption 1.0 §3.3.1 | Always |
| Refuse a `ConcatKDFParams` whose `AlgorithmID`, `PartyUInfo`, or `PartyVInfo` holds a character that is not a hexadecimal digit, before any key is decrypted. Surrounding whitespace, a `0x` prefix, and an odd number of digits stay valid | The schema types these attributes as `hexBinary`. Bergshamra panics on some values outside ASCII, and it derives the key without a value that it cannot decode. | XML Encryption 1.1 §5.4.1 | Always |
| Write decrypted content alone between the tags of its encrypted element. Accept it only when it is one element | Markup beside `EncryptedData`, such as a processing instruction, could otherwise complete a plaintext that is not one element and give a peer that cannot read it a readable identifier. | E93, XML Encryption 1.1 §6.1.1 | Always |
| Refuse content whose `Type` is not empty and does not end with `#Element` or `#Content`. When `Type` is absent or empty, refuse content whose `MimeType` is not empty and does not contain `xml` in lower case | Released versions accept every other declaration. SAML recommends `Type` and requires the exact `http://www.w3.org/2001/04/xmlenc#Element` when it is present, but refusing another accepted value now would break peers that send it. | Core §2.2.4, §2.3.4, §2.7.3.2, §6.1 | Always |
| Refuse decrypted content that has a character outside ASCII and names ISO-8859-1 in its first 200 bytes, as `encoding="iso-8859-1"` or `encoding='iso-8859-1'` in any letter case | Bergshamra writes the characters U+0080 to U+00FF of such content as single bytes, so the decrypter cannot tell which characters the peer encrypted. The refusal has the same outcome as any other content that cannot be decrypted. | XML Encryption 1.0 §4.2 | Always |
| Allow CBC by default, subject to the [integrity rule for unauthenticated `AuthnRequest` messages](web-browser-sso-acceptance.md#identity-provider-requested-subject-1). With `Reject`, refuse `aes128-cbc`, `aes192-cbc`, `aes256-cbc`, and `tripledes-cbc` before key decryption | Conformance §4.2 requires CBC decryption, but a trusted peer can use responses to modified CBC ciphertext as a decryption oracle, even for AES-GCM ciphertext under the same key. | E93, XML Encryption 1.1 §6.1.1, §6.1.3 | `XmlEncryptionPolicy::cbc_decryption`, `CbcDecryptionPolicy::Reject` |
| Charge each `xenc:EncryptedData`, `xenc:EncryptedKey`, and `xenc11:DerivedKey` one unit per configured decryption key against a per-message allowance of 16 by default, shared with revealed encrypted content. Count each additional copy of a shared key and its encrypted descendants again. Zero refuses encrypted input | It bounds unauthenticated key resolution and key-rollover retries that XML byte limits alone do not bound. | XML Encryption 1.0 §6.4 | `XmlEncryptionPolicy::max_decryption_work` |

A signature authenticates the signer but does not establish who encrypted
the ciphertext. OpenSAML 5.3.0, which the Shibboleth IdP uses, decrypts CBC
by default. Both OpenSAML and SimpleSAMLphp 2.4.13 let deployments disable it.

saml-rs, OpenSAML 5.3.0, and python3-saml 1.16.0 encrypt with CBC by default.
Shibboleth SP 3.6.1 does so when peer metadata lists no `EncryptionMethod`.

## Not supported

### Left out of the verifier

- Reference transforms other than the enveloped-signature transform followed
  by at most one canonicalization transform. Core §5.4.4 lets a verifier
  reject other algorithms such as XPath and XSLT. The crate limits the
  number and order of transforms. The dependency runs the
  transforms before it verifies `SignatureValue`, so an unauthenticated
  message could make the verifier run XPath, XSLT, or a chain of transforms.
  The verifier refuses such a signature before it processes any signature, as
  the [reference and coverage policies](#reference-and-coverage-processing)
  say.
- Several references, a reference whose `URI` is not `#` followed by an ID,
  and `ds:Object`. Core §5.4.2 requires one same-document reference to the
  signed element's `ID`. Another reference does not name the element that the
  signature is for, which is the shape that XML signature wrapping uses, and
  an external `URI` would make the dependency read a local file. A
  `ds:Object` can carry unsigned data, so Core §5.4.5 (E91) says a verifier
  should reject it. The verifier refuses such a signature before it processes
  any signature, as the
  [reference and coverage policies](#reference-and-coverage-processing) say.

### Not implemented in the encrypter

Core §6.2 as revised by E43 recommends a `ReferenceList` with a
`DataReference` back to the corresponding `EncryptedData`. The
[encryption template](../../src/crypto/enc/encrypt.rs#L165) follows the
§6.3 `EncryptedAttribute` example. It embeds the key in the data it
protects, so the recipient can associate them without an explicit
reference. OpenSAML Java 5.3.0 does the same for inline keys in
`Encrypter.java` (lines 449 to 459).

### Keys in authenticated content

For a key outside the encrypted element, `ds:KeyInfo` must contain only
`ds:RetrievalMethod` elements without transforms. Each must have type
`http://www.w3.org/2001/04/xmlenc#EncryptedKey` and name the same
unique `xenc:EncryptedKey` by `#Id`. Repeated references cost one key
copy per encrypted element. The uniqueness check covers
`Id`, `ID`, `id`, and `AssertionID` in any namespace across the document.

- A signed assertion can supply a key for its own subject or attributes.
  An assertion signature alone cannot authorize a key in response extensions.
- An authenticated response can supply keys for encrypted assertions,
  subjects, and attributes. The SP needs that coverage before it decrypts
  an assertion to use a key outside the assertion wrapper.
- An authenticated login, logout, or name identifier management request
  can supply keys for its encrypted identifiers. The IdP still leaves a
  CBC subject unread in an unauthenticated login request.

Lookup skips keys inside `ds:Signature`. The enveloped-signature transform
excludes the signature itself. The provider copies the selected key into
the temporary wrapper it passes to
[Bergshamra](https://docs.rs/bergshamra-enc/0.12.3/src/bergshamra_enc/decrypt.rs.html#201-220).
The usual algorithm, ciphertext and work limits apply to the copy.
The [two-attribute fixture](../../tests/fixtures/shared-encrypted-key.xml)
uses AES-256-GCM and RSA-OAEP with SHA-256 and MGF1-SHA256.
xmlsec1 1.3.13 decrypted both attributes independently.

### Not implemented in the decrypter

OpenSAML Java 5.3.0 illustrates the distinction. Its SAML
`Encrypter.java` (lines 153 and 478 to 575) defaults to peer keys.
It links one key by `RetrievalMethod` and several by `CarriedKeyName`.
`AbstractEncryptAction.java` (line 87) defaults to inline keys.
For several recipients, a peer that needs named keys or a later
reference would need support in Bergshamra.

- A `ds:RetrievalMethod` that names an `EncryptedKey` outside the
  [supported locations](#keys-in-authenticated-content). Mandatory,
  XML Encryption 1.0 §3.5, E43.
- Trying another key after a reference resolves inside the encrypted
  element. Bergshamra skips missing targets but returns the first
  resolved key's decryption result even on failure.
  [XML Encryption 1.0 §3.5.2](https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/#sec-ds-RetrievalMethod)
  permits several references and requires the targets to carry the same
  key value. They can wrap it for different recipients. E43 lines 798 to
  810 treat `Recipient` as a hint and allow rejection when several match.
  The provider does not use that hint to choose between external keys.
- A `ds:KeyName` that names an `EncryptedKey` by its `CarriedKeyName`, the
  E43 form for several recipients. Recommended, XML Encryption 1.0 §3.5,
  E43.
- Association of an `EncryptedKey` beside `EncryptedData` without a
  `ds:RetrievalMethod`. Optional, E43.
- An error for an `EncryptionMethod` child that its algorithm does not
  permit, or for a `KeySize` inconsistent with the algorithm. Mandatory,
  XML Encryption 1.0 §3.2. The decrypter checks neither. For example, it
  applies an `xenc11:MGF` under `rsa-oaep-mgf1p`.
- A `CipherReference` in place of `CipherValue` in an `EncryptedData` or
  `EncryptedKey`. Mandatory, XML Encryption 1.0 §3.3.1. Core §6, the SAML
  profiles and bindings, and Approved Errata 05 do not mention
  `CipherReference`, and the E43 examples carry the ciphertext in
  `CipherValue`. An assertion signature covers the reference in an
  `EncryptedID` or `EncryptedAttribute`, but not ciphertext outside that
  assertion (XMLDSig 1.1 §8.1.1), so a party that relays the message could
  replace the ciphertext under a verified signature. Core §6.2, as E93
  replaces it, recommends integrity protection before decrypting CBC
  ciphertext. The decrypter refuses every `CipherReference` before it
  decrypts any key.
- PBKDF2 key derivation in a key agreement or an `xenc11:DerivedKey`.
  Optional, XML Encryption 1.1 §5.1.1. The message sets PBKDF2's iteration
  count and output length (§5.4.2), so one `EncryptedKey` can demand seconds
  of work that `max_decryption_work` does not bound. The decrypter refuses it
  before any key is derived, as a key that does not decrypt. Key agreement
  with ConcatKDF, which §5.6.4 requires for ECDH-ES, still decrypts.
