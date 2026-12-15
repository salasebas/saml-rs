# Check peer metadata that writes `use` with a prefix

Metadata import now reads the `use` of a `KeyDescriptor` only from the
unqualified attribute. A prefixed attribute such as `md:use` or `x:use` is a
foreign attribute and does not set the key's purpose:

- `<KeyDescriptor x:use="signing" use="encryption">` publishes an encryption
  key. Before, in 0.8, the first attribute named `use` decided, so the key
  also verified the peer's signatures.
- `<KeyDescriptor use="encryption" x:use="signing">` publishes an encryption
  key, as before.
- `<KeyDescriptor md:use="encryption">` has no `use`, so its key verifies
  signatures and receives encrypted content. Before, the key was for
  encryption only.

This changes which certificates `Metadata::x509_certificates`,
`SpDescriptor`, and `IdpDescriptor` use to verify a peer's signatures and to
encrypt for it.

No code change is needed. If a peer's metadata writes `use` with a prefix,
ask the peer to write it unqualified. Until then, its signatures may now
fail to verify with `SamlError::NoTrustedCertificate` or
`SamlError::SignatureVerification`, or a key it published only with a
prefixed `use` may now verify its signatures.
