# Read decrypted elements with the namespaces of their encrypted element

When saml-rs decrypts an `EncryptedAssertion`, `EncryptedID`,
`NewEncryptedID`, or `EncryptedAttribute`, it now reads the decrypted element
with the namespaces in scope at the encrypted element. XML Encryption 1.1
§4.5.2 decrypts `EncryptedData` in the context of its parent, and that parent
is the encrypted element. The decrypted element that takes its place declares
each binding that the encrypted element changes from its own parent and that
the decrypted element does not declare itself. That includes an `xmlns=""`
that undeclares the parent's default namespace.

In 0.8, the decrypted element took its namespaces from the parent of the
encrypted element:

- A prefix declared only on the encrypted element failed with
  `SamlError::Xml`. Such a message now decrypts.
- A prefix that the encrypted element bound to another namespace was read
  with the parent's namespace. It is now read with the encrypted element's
  namespace. A SAML element that this moves out of its namespace is refused
  as it would be in plaintext, for example with `SamlError::ProtocolProfile`
  in an SSO response.

The change applies to the service provider's SSO responses, the identity
provider's requested `Subject`, and both roles in single logout and name
identifier management. No API changes.

## Ask peers that sign encrypted assertions with inclusive canonicalization to switch to exclusive

Inclusive canonicalization covers every namespace in scope. The namespaces in
scope at a decrypted assertion now include each one that its
`EncryptedAssertion` declares, unless the `Response` binds that prefix to the
same namespace or the assertion declares the prefix itself. Suppose a peer
signs an assertion with inclusive canonicalization, encrypts it, and declares
such a namespace on the `EncryptedAssertion`, for example `xmlns:xenc`. That
signature now fails with `SamlError::SignatureVerification`. Ask the peer to
sign the assertion with exclusive canonicalization, which SAML Core §5.4.3
recommends.

## Ask peers to keep the bindings of `PrefixList` prefixes as they signed them

Exclusive canonicalization covers each prefix that its
`InclusiveNamespaces` `PrefixList` names in the same way as inclusive
canonicalization covers every prefix. saml-rs names the prefix of each
`xsi:type` value in that list when it signs. Such a signature verifies only
while each listed prefix has, at the decrypted assertion, the binding that
was in scope at the assertion when it was signed. It fails when the
`EncryptedAssertion` declares a listed prefix, such as `xmlns:xs`, that was
not in scope there, even when the attribute value declares the same prefix.
It also fails when that declaration binds the prefix to another namespace. A
wrapper that declares the binding the assertion was signed with keeps it,
also when the `Response` no longer declares it. Ask such a peer to keep the
namespaces in scope at a signed assertion as they were when it signed.

## Raise the attribute limit for many declarations on an encrypted element

`XmlLimits::max_attributes_per_element` counts the declarations that the
decrypted element takes from its encrypted element, beside its own
attributes and declarations. The default is 64. If an encrypted element
declares many namespaces that its parent does not, raise that limit.
