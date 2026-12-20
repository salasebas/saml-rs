---
title: "Security"
description: "Replay storage, message checks, signature trust, decryption policies, and resource limits."
---

For HTTP-POST and [PAOS login](conformance/ecp.md), supply a replay cache.
Share it across replicas of the same provider.

## Message checks

- The SP checks the issuer, status, assertion time window, audience, destination, recipient, bearer subject confirmation, and `InResponseTo` on login.
- Logout checks cover the issuer and the link between each response and its request.
- The crate rejects DOCTYPE declarations and external entities. It limits XML parsing before authentication and caps HTTP-Redirect DEFLATE output.
- The crate escapes values in generated XML and HTML forms, including metadata endpoint locations and attribute values. Its root declares `#![forbid(unsafe_code)]`.

Each local role can set `XmlPolicy::schema_validator` for received protocol XML, SOAP envelopes, and decrypted protocol documents. To apply the callback to signed IdP or SP metadata, use `from_signed_metadata_with_xml_policy`. To choose a different trust policy, use `from_metadata_xml_with_xml_policy`. See [XML schema validation](conformance/xml-schema-validation.md).

## Signature trust and coverage

The [XML signature verifier](../explanation/xml-signature-recommendations.md) trusts only keys pinned in metadata. Inline `<KeyInfo>` cannot establish trust. For a certificate chain in one `X509Data`, the importer selects the end-entity key. The verifier uses that key without a public CA lookup or a certificate expiry check.

- `MetadataTrustPolicy::RequireSignature` requires a signature over the metadata root. When the IdP requires signed `AuthnRequest` messages, the signature must cover the request root.
- A signature that authenticates a SAML element must have exactly one reference. It must identify the parent element by its unqualified `ID`. The verifier checks local digests and reference coverage. It returns only verified content for extraction.
- The verifier checks for duplicate IDs and signature wrapping. It rejects an `Assertion` or `Signature` inside `SubjectConfirmationData`.
- Detached Redirect and SimpleSign signatures cover the fields the parser consumes.

## Verification limits

| Resource | Limit |
| --- | --- |
| Signatures per message | 16 |
| Elements per `SignedInfo` | 64 |
| Certificates per `X509Data` with a crypto provider | 8 |
| Certificates across distinct multi-certificate groups in selected roles | 32 per metadata import or aggregate lookup with a crypto provider |
| Explicitly truncated XML HMAC | At least 160 bits, 192 for HMAC-SHA384, or 256 for HMAC-SHA512 |

Groups with identical certificate texts in the same order count once. The verifier also [limits total canonicalization work](conformance/xml-security-algorithms.md#reference-and-coverage-processing).

## Decryption

The crate allows CBC decryption by default. A trusted signer can submit modified CBC ciphertext and use your responses as a decryption oracle. Accepting CBC also puts AES-GCM ciphertext under the same key at risk.

When all peers use AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to `CbcDecryptionPolicy::Reject`. The SP checks encryption algorithms in the parsed response to decide whether CBC requires a response signature. This check avoids canonicalizing each encrypted assertion.

Before decrypting any key, the crate rejects the following inputs.

- CBC ciphertext when the policy rejects CBC.
- RSA-v1.5 key transport unless `XmlEncryptionPolicy::rsa15_key_transport` is `Rsa15KeyTransportPolicy::AllowDecryption`.
- `EncryptedData` or `EncryptedKey` that uses `CipherReference` for its ciphertext.

## Report a vulnerability

[Report suspected vulnerabilities privately](https://github.com/salasebas/saml-rs/security/advisories/new). Until 1.0, only the latest minor release receives security fixes. See [SECURITY.md](https://github.com/salasebas/saml-rs/blob/main/SECURITY.md).
