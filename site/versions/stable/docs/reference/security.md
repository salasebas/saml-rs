---
title: "Security"
description: "Replay protection, XML signatures, encryption policies, and limits on received messages."
---

Your application must supply replay storage for HTTP-POST SSO. The crate forbids unsafe Rust with `#![forbid(unsafe_code)]`.

## Message checks

- SSO checks the issuer, status, assertion time window, audience, destination, recipient, bearer subject confirmation, and `InResponseTo`.
- Logout checks the issuer and matches the response to its request.
- Redirect and SimpleSign verification covers the same fields the flow parser reads.

## XML signatures

The [XML signature verifier](../explanation/xml-signature-recommendations.md) trusts only keys pinned in metadata. Inline `<KeyInfo>` cannot establish trust.

- `MetadataTrustPolicy::RequireSignature` requires a signature over the metadata root. When the IdP requires signed `AuthnRequest` messages, the signature must cover the request root.
- A signature that authenticates a SAML element must have exactly one reference, to its parent by its unqualified `ID`. The verifier checks local references and digests and returns only verified content for extraction.
- The verifier rejects an `Assertion` or `Signature` inside `SubjectConfirmationData`.
- Explicit HMAC truncation requires at least 160 bits. HMAC-SHA384 requires 192 bits and HMAC-SHA512 requires 256 bits.

When one `X509Data` contains a certificate chain, the metadata importer selects the end-entity key. The verifier uses that pinned key without a public CA lookup or certificate expiry check. It still checks signatures, digests, references, duplicate IDs, and signature wrapping.

## Processing limits

The crate bounds XML parsing before authentication, rejects DOCTYPE declarations and external entities, and limits HTTP-Redirect DEFLATE output. It escapes values in generated XML and HTML forms.

| Resource | Limit |
| --- | --- |
| Certificates per `X509Data` with a crypto provider | 8 |
| Certificates across distinct multi-certificate groups in selected roles | 32 per metadata import or aggregate lookup with a provider |
| Signatures per message | 16 |
| Elements per `SignedInfo` | 64 |

Identical certificate texts in the same order count once. The verifier also [limits total canonicalization work](conformance/xml-security-algorithms.md#reference-and-coverage-processing).

## Encryption

Before decrypting any key, the crate rejects both of these cases.

- `EncryptedData` or `EncryptedKey` uses a `CipherReference`.
- The message uses RSA-v1.5 key transport and `XmlEncryptionPolicy::rsa15_key_transport` differs from `Rsa15KeyTransportPolicy::AllowDecryption`.

The SP checks encryption algorithms in the parsed response to decide whether CBC requires a response signature. This check avoids canonicalizing each encrypted assertion.

CBC decryption is on by default. A peer whose signature you trust can submit modified CBC ciphertext and use your responses to infer plaintext. This also puts AES-GCM ciphertext encrypted with the same key at risk.

If all peers use AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to `CbcDecryptionPolicy::Reject`. The crate then rejects CBC before decrypting any key.

## Schema validation

Each local role can set `XmlPolicy::schema_validator` for received protocol XML, SOAP envelopes, and decrypted protocol documents. To apply [schema validation](conformance/xml-schema-validation.md) to metadata, use `IdpDescriptor::from_metadata_xml_with_xml_policy` or `SpDescriptor::from_metadata_xml_with_xml_policy`.

## Report a vulnerability

[Report suspected vulnerabilities privately](https://github.com/salasebas/saml-rs/security/advisories/new). Until 1.0, only the latest minor release receives security fixes under the [security policy](https://github.com/salasebas/saml-rs/blob/v0.9.0/SECURITY.md).
