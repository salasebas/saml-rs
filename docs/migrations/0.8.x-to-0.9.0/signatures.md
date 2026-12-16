# Update XML signing and verification

[Upgrade guide](README.md)

## Configure signing

Replace `TemplatePolicy::signature_config` and `SignatureConfig::prefix` with
`TemplatePolicy::signature_prefix`, a `String` that defaults to `ds`. Use an
XML NCName that does not start with `xml` in any case. The prefix now applies
to assertions too. Remove `SignatureConfig`, `SignatureAction`, `reference`,
and `action`. Signatures follow `Issuer` or come first when the element has no `Issuer`.

Replace `saml_rs::constants::digest_for_signature` with a digest URI such as
`saml_rs::constants::digest_algorithm::SHA256` or use `DigestAlgorithm::as_uri`.
Map arbitrary signature URIs in your application.

For `AlgorithmPolicy::signature`, you can replace `SignatureAlgorithm::Custom`
with `EcdsaSha256`, `EcdsaSha384`, `EcdsaSha512`, or `Ed25519`. Use a matching
key and certificate. A key family mismatch returns `SamlError::Invalid` at
build time. On `crypto-fips`, Ed25519 returns `SamlError::Unsupported`.
Use ECDSA-SHA256 with P-256 for compatibility.

Leave `AlgorithmPolicy::signed_reference_transforms` empty for defaults.
Otherwise, put `TransformAlgorithm::EnvelopedSignature` or its custom URI
first. Both builders reject other first entries with `SamlError::Invalid`.

## Check peer signatures

Every profile checks message signatures, SOAP body message signatures,
and metadata root signatures before verification. Ask peers to follow
these rules.

- Use one `Reference` with `URI="#ID"` naming the enclosing element's ID.
  Apply the enveloped-signature transform first, then at most one
  canonicalization transform.
- Use exclusive canonicalization with or without comments.
  `StrictRsaSha2` now accepts both for `SignedInfo` and the reference.
  Other profiles also allow inclusive Canonical XML 1.0 or 1.1.
  Omit comments in `SignedInfo` if canonicalization preserves them.
- Include exactly one `SignedInfo`, `SignatureValue`, `CanonicalizationMethod`,
  `SignatureMethod`, `Transforms`, `DigestMethod`, and `DigestValue`.
  Allow at most one `KeyInfo` and one `HMACOutputLength`. Omit `ds:Object`.
- Regenerate truncated HMAC signatures with at least 192 bits for SHA-384
  or 256 for SHA-512. Shorter values on responses and assertions return
  `SamlError::SignatureVerification`, even under `StrictRsaSha2`.

Update receive handlers for these `SamlError` variants.

| Input | Error |
| --- | --- |
| Unsupported transform or wrong transform namespace | `AlgorithmUnsupported` |
| Empty URI, bare `#`, or XPointer | `ReferenceResolution` with `UnsupportedReferenceUri` |
| External URI | `ReferenceResolution` with `ExternalReference` |
| Other structural error or wrong signed element | `SignedReferenceMismatch` |

SOAP requires the body message's own ID. Any other URI gives
`SignedReferenceMismatch`. Artifact and name identifier management
responders return `Requester` with `RequestDenied` when allowed.
Inspect `AnsweredArtifact::error` or `RefusedNameIdManagement::signature_error`
for the cause. Signed metadata import reports most structural errors as
`SignedReferenceMismatch`.

## Handle fixed limits

If you matched `SamlError::Invalid` with `ERR_XML_LIMIT_EXCEEDED`,
match `SamlError::LimitExceeded` on `limit` and `maximum`.
`XmlLimits` cannot raise these limits.

| `ResourceLimit` | Maximum |
| --- | --- |
| `XmlSignatures` | 16 per message across verification before and after decryption. Repeat checks count again. |
| `SignedInfoElements` | 64 per `SignedInfo`, including itself |
| `CanonicalizationWorkPerElement` | 32 units per document element across signatures. Use exclusive canonicalization and shorten prefix lists. |

## Update signed XML fixtures

Since 0.8.1, exclusive reference transforms protect plaintext `xsi:type`
namespaces with `ec:InclusiveNamespaces`. Expect `PrefixList="xs"` for
`xs:string` and `#default` for unprefixed values. Encrypted values add
no prefixes. In signed HTTP-POST `StartSso::extension` values, use explicit
prefixes for peers that reject `#default`. Rename prefixes containing
U+1680 to avoid `SamlError::Invalid`.

## Verify assertions in unsigned responses

With a decryption credential, `finish_sso` and `accept_unsolicited_sso`
now accept mixed plaintext and encrypted assertions over HTTP-POST and
HTTP-Artifact when each has a verified IdP signature and policy permits.
Sign before encryption. The first bearer assertion with an `AuthnStatement`
in document order supplies the session.

- Replace checks for `ERR_UNDEFINED_ENCRYPTED_ASSERTION` with
  `SamlError::PotentialWrappingAttack` when only some assertions carry
  signatures. If all assertions are unsigned, expect `SamlError::SignatureMissing`.
- For multiple assertions with encrypted identifiers or attributes, drop
  the old `Unsupported` check. Match `EncryptionRequired` for plaintext
  elements that `XmlEncryptionPolicy` requires encrypted.
- Without a credential, the SP ignores encrypted assertions but rejects
  encrypted attributes in the consumed assertion. Even without a credential,
  the default `RequireForEncryptedCbc` requires a signed response for
  AES-CBC or Triple DES assertions. Missing coverage returns
  `SignedReferenceMismatch` if another signature verified, otherwise
  `SignatureMissing` if none exists. RSA-v1.5 still requires explicit selection.

Decrypted signatures now always inherit response namespaces during
verification, including in signed responses and SimpleSign. They do not
inherit `xml:*` attributes. Use exclusive canonicalization to avoid
`SignatureVerification` when the response adds namespaces. Count inherited
declarations toward `XmlLimits::max_attributes_per_element` (default 64).
Under `AssertionSignaturePolicy::RequireSigned`, a missing signature can
now return `SignatureMissing` before XML or duplicate-ID errors.
