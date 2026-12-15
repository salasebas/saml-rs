# Update SSO response signing

[How to upgrade from 0.8 to 0.9](README.md)

If any of the peer's SAML 2.0 `SPSSODescriptor` elements sets
`WantAssertionsSigned` to `true` or `1`, the IdP now signs the assertion. The
previous behavior treated this flag as false when the peer published several
SAML 2.0 SP roles.

The IdP signs each SSO response it generates with `RespondSso::post()` or
`RespondSso::artifact(delivery)`. An SP that requests signed assertions
now receives both signatures. HTTP-POST-SimpleSign still uses a detached
response signature. `IdentityProvider::issue_artifact` stores the XML you
supply without adding a signature.

Remove `.sign_response()` and `.allow_unsigned_encrypted_cbc()` from every
`RespondSso` call. For example, replace `RespondSso::post().sign_response()`
with `RespondSso::post()`. For HTTP-Artifact, use `RespondSso::artifact(delivery)`.

`RespondSso` no longer allows an unsigned response around a CBC-encrypted
assertion. If you used that option, check that the SP accepts the signed
response. The SP option `ResponseSignaturePolicy::AllowUnsignedEncryptedCbc`
still applies to incoming responses.
