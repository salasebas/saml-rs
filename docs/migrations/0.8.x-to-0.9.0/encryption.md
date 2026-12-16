# Update encryption settings and peer metadata

[Upgrade guide](README.md)

## Check peer certificates

Under `md:KeyDescriptor`, bind all three certificate elements to the XML
Signature namespace. Otherwise `x509_certificates` ignores the certificate,
verification can fail, and encryption can return `SamlError::MissingMetadata`.
Ask the publisher to correct and re-sign signed metadata.

```xml
<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
	<ds:X509Data><ds:X509Certificate>MIIC...</ds:X509Certificate></ds:X509Data>
</ds:KeyInfo>
```

With `EncryptIdentifiers`, logout and name identifier management now try
the receiving role's keys in order until one works. No certificate gives
`MissingMetadata`. If all fail, expect the first key's `Crypto` error.
Without a crypto provider, logout now returns `Unsupported` before lookup.

Check HTTP-Redirect URL limits. Each outgoing `xenc:EncryptedKey` now
includes the recipient certificate in `ds:KeyInfo`, adding about 1.3 KB
for a typical 2048-bit RSA certificate before compression.

## Check key transport on crypto-fips

Confirm peers support XML Encryption 1.1 RSA-OAEP with SHA-256 and
MGF1-SHA256, the new `crypto-fips` default. Remove explicit
`AlgorithmPolicy::key_encryption` overrides using `RsaOaepMgf1p` or either
custom OAEP URI. They still fail during encryption with `SamlError::Crypto`.
Alternatively, select `KeyEncryptionAlgorithm::RsaOaep` with SHA-256,
SHA-384, or SHA-512. Other providers still default to `RsaOaepMgf1p`.

## Update peers that send encrypted elements

Ask peers to make these changes.

- Put ciphertext in `xenc:CipherValue` for both `EncryptedData` and
  `EncryptedKey`. Even a local `CipherReference` now fails before key
  decryption with `SamlError::Unsupported`.
- For ECDH-ES, replace PBKDF2 with ConcatKDF. Since 0.8.1, PBKDF2
  fails with `SamlError::Crypto`.

SSO response handlers return the corresponding error. Name identifier
management returns `NameIdManagementRefusal::UndecryptableIdentifier`
or `UndecryptableNewIdentifier`. Inspect `decryption_error()` for the cause.
Logout proceeds without a `NameID`. For an `AuthnRequest`, `receive_sso`
returns `RequestedSubjectIdentifier::EncryptedId`.
