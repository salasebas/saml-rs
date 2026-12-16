---
title: "Security"
description: "Properties of the crate. HTTP-POST SSO requires caller-owned replay storage. The signature trust model is XML signatures."
---

Properties of the crate. HTTP-POST SSO requires caller-owned replay storage. The signature trust model is [XML signatures](../explanation/xml-signature-recommendations.md).

- `#![forbid(unsafe_code)]` on the crate root.
- DOCTYPE and XXE rejection, with bounded XML parsing before authentication.
- Escaping of values in generated XML, such as metadata endpoint locations and SAML attribute values, and in generated HTML forms.
- Response checks for issuer, status, assertion time window, audience, destination, recipient, bearer subject confirmation, and `InResponseTo`.
- Logout checks for issuer and request/response correlation.
- Signed metadata must cover the signed root when `MetadataTrustPolicy::RequireSignature` is selected.
- Signed `AuthnRequest` messages must cover the request root when signed requests are required.
- Detached Redirect and SimpleSign signatures are bound to the fields the flow parser consumes.
- HTTP-Redirect raw DEFLATE output is limited.
- Inbound SAML XML signatures trust metadata-pinned keys only. Inline `<KeyInfo>` is not a trust anchor.
- A signature that authenticates a SAML element must have one reference to its parent, using that element's unqualified `ID`.
- An `Assertion` or `Signature` nested under `SubjectConfirmationData` is rejected.
- Only content covered by a verified reference is returned for extraction.
- Local digest and reference coverage is required.
- Explicit XML HMAC truncation requires at least 160 bits, with higher minimums of 192 bits for HMAC-SHA384 and 256 bits for HMAC-SHA512.
- When metadata contains a certificate chain in one `X509Data`, the importer selects the end-entity key. The signature verifier uses the pinned key without a public CA lookup or a certificate expiry check. Signature, digest, reference, duplicate-ID, and wrapping checks stay on.
- With a crypto provider, each metadata import or aggregate lookup allows up to 8 certificates per `X509Data` and 32 across distinct multi-certificate groups in the selected roles. Identical certificate texts in the same order count once.
- The verifier processes up to 16 signatures per message and 64 elements per `SignedInfo`. It also [limits the combined work of canonicalization](conformance/xml-security-algorithms.md#reference-and-coverage-processing).
- RSA-v1.5 key-transport decryption is refused before any key is decrypted unless `XmlEncryptionPolicy::rsa15_key_transport` is `Rsa15KeyTransportPolicy::AllowDecryption`.
- An `EncryptedData` or `EncryptedKey` that names its ciphertext with a `CipherReference` is refused before any key is decrypted.
- The SP checks encrypted assertion algorithms in the parsed response. It can decide whether CBC requires a response signature without canonicalizing each encrypted assertion.
- CBC data encryption is decrypted by default. A peer whose signature you accept can send changed CBC ciphertext that was encrypted for your key and read your answers as a decryption oracle, and decrypting CBC with a key also weakens AES-GCM ciphertext for it. When every peer encrypts with AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to `CbcDecryptionPolicy::Reject` to refuse CBC before any key is decrypted.

Schema validation is optional defence in depth through `XmlPolicy::schema_validator`, scoped to each local role. It covers received protocol XML, SOAP envelopes, and decrypted protocol documents. Import metadata with `IdpDescriptor::from_metadata_xml_with_xml_policy` or `SpDescriptor::from_metadata_xml_with_xml_policy` to apply the callback there too. See [XML schema validation](conformance/xml-schema-validation.md) for its scope.

Report a suspected vulnerability in private, through the [private vulnerability reporting form](https://github.com/salasebas/saml-rs/security/advisories/new). Until 1.0, only the latest minor release receives security fixes. The policy text is [SECURITY.md](https://github.com/salasebas/saml-rs/blob/v0.9.0/SECURITY.md).
