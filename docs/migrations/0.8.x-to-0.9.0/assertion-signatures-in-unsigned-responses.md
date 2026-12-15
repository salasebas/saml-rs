# Handle unsigned responses whose assertions are each signed

An HTTP-POST or HTTP-Artifact `Response` without a `Response` signature is
accepted when a verified signature of the identity provider covers each of
its assertions. With a decryption credential, the service provider now
applies that rule to encrypted assertions too. It decrypts each
`EncryptedAssertion` and checks the signature inside it. This applies to
`ServiceProvider::finish_sso`, `accept_unsolicited_sso`, and their
outstanding-logout and resolver variants.

## A plaintext and an encrypted assertion in one response

Before, in 0.8, a service provider with a decryption credential refused an
unsigned `Response` that carried a plaintext `Assertion` and an
`EncryptedAssertion` whenever the plaintext assertion's signature verified.
When the policy required no `Response` signature, it returned
`SamlError::Crypto` with `ERR_UNDEFINED_ENCRYPTED_ASSERTION`, even when the
service provider required no encryption and both assertions were signed.
When it required one, as the default does for a CBC `EncryptedAssertion`, it
returned `SamlError::SignedReferenceMismatch` before decryption, as it still
does.

Now:

- When each assertion is signed, the response is accepted. The signature
  of an encrypted assertion is inside its encryption.
- When one assertion is signed and another has no signature, the response
  is refused with `SamlError::PotentialWrappingAttack`, as a response with an
  unsigned plaintext assertion is.
- A signature that does not verify still returns
  `SamlError::SignatureVerification`, or `SamlError::AlgorithmUnsupported`
  when the crypto provider does not implement its algorithm, as
  [the errors guide](errors.md#match-signatureverification-or-algorithmunsupported-when-no-key-can-check-the-signature)
  says. A response with no signature at all returns
  `SamlError::SignatureMissing`.

`SsoSession` reads the first bearer assertion with an `AuthnStatement`, in
document order. A decrypted assertion stands in the place of its
`EncryptedAssertion`, so the session can now come from either assertion.

Who must change: code that matched `ERR_UNDEFINED_ENCRYPTED_ASSERTION` to
detect such a response. Match `SamlError::PotentialWrappingAttack` for the
refused case. `SamlError::EncryptionRequired` reports only a plaintext
element that `XmlEncryptionPolicy` requires in encrypted form.

The relaxation keeps two refusals that run before any decryption. Under the
default `ResponseSignaturePolicy::RequireForEncryptedCbc`, an
`EncryptedAssertion` that uses AES-CBC or Triple DES still needs a
`Response` signature. Without one, the response is refused before decryption,
with `SamlError::SignedReferenceMismatch` when another signature verified and
`SamlError::SignatureMissing` when none is present. RSA-v1.5 key transport is
still refused unless it is selected.

## Encrypted identifiers and attributes in several assertions

Before, in 0.8, an unsigned `Response` with more than one assertion was
refused with `SamlError::Unsupported` when any assertion carried an
`EncryptedID` or `EncryptedAttribute`, or when `XmlEncryptionPolicy` selected
identifier or attribute encryption. The message was "EncryptedID or
EncryptedAttribute in several assertions requires a signed Response". This
happened even when each assertion was signed.

Now the service provider decrypts these elements once the signature of each
assertion has verified. The session reports the decrypted `NameID` and
attributes. Each element follows its own `XmlEncryptionPolicy` field. With
`identifiers` set to `EncryptIdentifiers`, a plaintext `NameID` in any
assertion returns `SamlError::EncryptionRequired` with `element: "NameID"`.
With `attributes` set to `EncryptAttributes`, a plaintext `Attribute` returns
it with `element: "Attribute"`. A plaintext element whose encryption is not
selected is accepted. Code that matched that `SamlError::Unsupported`
message no longer sees it. Match `EncryptionRequired` if you select element
encryption.

## Without a decryption credential

Nothing changes for an `EncryptedAssertion`. The service provider neither
decrypts nor uses it. The session and the signature, issuer, and replay
checks use only the plaintext assertions, so a plaintext assertion signed
beside an unsigned `EncryptedAssertion` still establishes the session. Under
the default `RequireForEncryptedCbc`, a CBC `EncryptedAssertion` in an
unsigned response is still refused. An `EncryptedAttribute` in the
consumed assertion now fails the response, as
[Configure a decryption key for encrypted attributes](sso-attributes.md#7-configure-a-decryption-key-for-encrypted-attributes)
describes.
