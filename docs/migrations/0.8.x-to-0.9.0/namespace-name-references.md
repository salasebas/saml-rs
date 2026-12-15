# Handle the limits on namespace names

[How to upgrade from 0.8 to 0.9](README.md)

saml-rs now bounds the namespace names of a received document in two ways,
before any signature is verified:

- The prefixes and namespace names declared on an element and its ancestors
  total at most `XmlLimits::max_attribute_value_bytes`, 16 KiB by default. A
  document over this total fails with `SamlError::LimitExceeded` and
  `ResourceLimit::XmlNamespaceNameBytesInScope`.
- `XmlLimits::max_bytes`, 1 MiB by default, also bounds the namespace names
  that the document writes with a character or entity reference, such as
  `xmlns:p="urn:ex&#97;mple"`, or that hold a quotation mark. Such a name
  counts once for each element and attribute name in its namespace. While it
  is the default namespace, it also counts once for each element in its scope
  that declares a namespace. A document over the limit fails with
  `SamlError::LimitExceeded` and `ResourceLimit::XmlDecodedNamespaceNameBytes`.

The limits apply to every typed receive operation of both roles, on every
binding, and to metadata imports. A SOAP receive operation returns
`SamlError::SoapEnvelope` with a `Client` fault, and its source is that
`SamlError::LimitExceeded`.

Any other namespace name counts only toward the first limit. saml-rs now stores each namespace name of a document once, however
many names use it.

Before, in 0.8, saml-rs copied the namespace name for each element and
qualified attribute name in that namespace, and the signature verifier did
the same for a name written with a reference. The canonicalization of a
signature copied the namespaces in scope for each element. A message within
the input limit could make them allocate more than a thousand times its size.

No code change is needed. SAML messages and metadata declare a few hundred
bytes of namespace names, and write them without references. When a peer's
messages or metadata hit a limit, ask the peer to remove the namespace
declarations that it does not use, and to write a namespace name without
references where XML allows it. A namespace name that needs a reference, such
as `&amp;` for an ampersand, counts once for each use. For a document that
you expect to use such a name often, raise `XmlLimits::max_bytes`.
