# Move peers from PBKDF2 to ConcatKDF key derivation

Since 0.8.1, an entity refuses an encrypted element whose key agreement derives its
key with PBKDF2 (`http://www.w3.org/2009/xmlenc11#pbkdf2`). Only an entity
with an elliptic-curve decryption credential could decrypt one before.

The refusal is handled like any key the entity cannot decrypt. An SSO
response and an encrypted assertion element return `SamlError::Crypto`. A
name identifier management request is refused with
`NameIdManagementRefusal::UndecryptableIdentifier` or
`UndecryptableNewIdentifier`, and `RefusedNameIdManagement::decryption_error()`
returns the `SamlError::Crypto`. A logout request or an `AuthnRequest` whose
`EncryptedID` uses it continues with the identifier unread.

Key agreement with ConcatKDF, which XML Encryption 1.1 requires for ECDH-ES,
still decrypts, and so do RSA key transport and every encryption that 0.8
wrote. Configure a peer that sends PBKDF2 to use ConcatKDF. The receiving
application keeps its Rust API calls and credentials.
