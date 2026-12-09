# Handle encrypted elements that name their ciphertext with `CipherReference`

This change affects code that receives encrypted SAML elements. No code fails
to compile.

saml-rs now refuses a received `EncryptedAssertion`, `EncryptedID`,
`EncryptedAttribute`, or `NewEncryptedID` whose `EncryptedData` or
`EncryptedKey` names its ciphertext with an `xenc:CipherReference` instead of
holding it in an `xenc:CipherValue`. It refuses the element before it
decrypts any key, wherever the reference points. saml-rs 0.8 decrypted such an
element when the reference named ciphertext inside the same encrypted element.
A reference to ciphertext elsewhere in the message did not decrypt in 0.8
either, and failed with `SamlError::Crypto`.

Each operation answers such an element as follows:

- `finish_sso`, `accept_unsolicited_sso`, and their variants return
  `SamlError::Unsupported` for an `EncryptedAssertion`, or for an
  `EncryptedID` or `EncryptedAttribute` in an assertion.
- `receive_name_id_management` and `receive_name_id_management_redirect`
  refuse the request with
  `NameIdManagementRefusal::UndecryptableIdentifier` or
  `UndecryptableNewIdentifier`. `decryption_error` returns the
  `SamlError::Unsupported`.
- `receive_slo` and `receive_slo_with_async` read the `LogoutRequest`
  without a `NameID`, as for an `EncryptedID` that no configured key
  decrypts.
- `receive_sso` returns the requested `Subject` with
  `RequestedSubjectIdentifier::EncryptedId`, as for an `EncryptedID` that it
  does not decrypt.

An element whose ciphertext is in `CipherValue` decrypts as before. No code
change is needed unless a peer sends a `CipherReference`. Ask that peer to
put the ciphertext in `CipherValue`.
