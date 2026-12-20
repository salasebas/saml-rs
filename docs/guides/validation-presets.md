# Configure validation

Start with `SpValidationPolicy::default()` or `IdpValidationPolicy::default()`.
Pass the policy to `validation` on the provider or configuration builder.
Each field changes one rule. See the [security controls](../security-controls.md)
for the checks and responsibilities that apply to each exchange.

## Login requests

By default, the SP allows NameID creation. For browser login,
`SignWhenIdpWants` signs the request when the IdP sets
`WantAuthnRequestsSigned` in metadata and the SP has the right key.
Without that key, the SP sends an unsigned request. The IdP can refuse it.

[PAOS login](../conformance/ecp.md) signs by default even with the browser
policy `DoNotSign`. The SP needs a signing key unless you call
`allow_unsigned_authn_request()` and neither provider requires signing in metadata.

The IdP accepts unsigned browser login requests unless SP metadata requires
signatures. To require signatures from every SP and keep the current XML
signature profile, use `.validation(policy.require_signed_authn_requests())`.

## Login responses

The SP checks every audience restriction it receives on the selected bearer
assertion. To reject an assertion that lacks a restriction, set `audience`
to `AudienceValidationPolicy::RequireRestriction`.

For a successful POST response, a signed response can cover an unsigned
assertion. To require a signature on the assertion itself, set
`assertion_signatures`. To restrict XML signatures to RSA-SHA2 as well,
set `xml_signatures` on the same policy.

```rust
use saml_rs::{AssertionSignaturePolicy, ServiceProvider, SpValidationPolicy, XmlSignatureProfile};

fn provider() -> Result<ServiceProvider, saml_rs::SamlError> {
	let mut policy = SpValidationPolicy::default();
	policy.assertion_signatures = AssertionSignaturePolicy::RequireSigned;
	policy.xml_signatures = XmlSignatureProfile::StrictRsaSha2;
	ServiceProvider::builder("https://sp.example.com/metadata")
		.acs_post("https://sp.example.com/acs")
		.validation(policy)
		.build()
}
```

## XML signatures

Both roles use `XmlSignatureProfile::ExcludeWeakAlgorithms` by default.
It rejects MD5 and RIPEMD-160 signatures and digests, and RSA keys shorter
than 2048 bits. `AllowWeakAlgorithms` relaxes those checks.
For [signed metadata](typed-api.md#import-signed-metadata),
`MetadataTrustPolicy::RequireSignature` and
`RequireSignatureAllowingInclusiveCanonicalization` enforce the same
algorithm restrictions. `RequireSignatureAllowingWeakAlgorithms` relaxes them.

Trust the publisher independently of the XML. A certificate in a
`KeyDescriptor` cannot authenticate its own publisher. `Unverified` skips
verification even when the document contains a signature. For a chain in
one `X509Data`, the importer selects the end-entity key. The verifier
pins the key without checking the certificate chain or expiration.
Inline `KeyInfo` can change which trusted key the verifier tries first.

A valid signature can survive a move to another part of the document.
To authenticate its parent, the signature must reference that parent's
unqualified `ID` with exactly one reference. A signed sibling cannot
authenticate the parent. Read identity from the verified session.
See [reference and coverage processing](../conformance/xml-security-algorithms.md#reference-and-coverage-processing)
for the wrapping checks and canonicalization limits.

## Verification limits

| Resource | Limit |
| --- | --- |
| Signature checks across all passes, including after decryption | 16 per message or metadata document |
| Elements per `SignedInfo`, including itself | 64 |
| Certificates per `X509Data` with a crypto provider | 8 |
| Certificates across distinct multi-certificate groups in selected roles with a crypto provider | 32 per metadata import or aggregate lookup |
| [Explicit XML HMAC truncation](../conformance/xml-security-algorithms.md#hmac-truncation) | At least 160 bits, 192 for HMAC-SHA384, or 256 for HMAC-SHA512 |

Groups with identical certificate texts in the same order count once.
For additional [schema checks](../conformance/xml-schema-validation.md),
set `XmlPolicy::schema_validator` on each local role.

## Decryption

When all peers use AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to
`CbcDecryptionPolicy::Reject`. By default, the crate accepts CBC. A trusted
signer can learn about plaintext from your responses to modified CBC
ciphertext. This also puts AES-GCM ciphertext under the same key at risk.

The SP requires a signed response for a CBC-encrypted assertion by default.
Without that signature, even an outsider could distinguish decryption
outcomes. Consider `ResponseSignaturePolicy::AllowUnsignedEncryptedCbc`
only for an IdP that signs the assertion, cannot sign the response, and
cannot use AES-GCM.

Keep RSA-v1.5 key transport disabled. Use RSA-OAEP. The crate rejects
`CipherReference` in `EncryptedData` and `EncryptedKey` before decrypting
any key. See [encryption algorithms by provider](../conformance/xml-security-algorithms.md#encryption-algorithms-by-provider).
