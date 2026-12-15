# Handle the limits on namespace names

[How to upgrade from 0.8 to 0.9](README.md)

If you match `ERR_XML_LIMIT_EXCEEDED` in a `SamlError::Invalid` message from
0.8.1, match the `limit` field of `SamlError::LimitExceeded` instead. For a
SOAP envelope, check the source of `SamlError::SoapEnvelope` with a
`Client` fault.

| `ResourceLimit` variant | What the reader counts | Default maximum |
| --- | --- | --- |
| `XmlNamespaceNameBytesInScope` | Bytes of prefixes and namespace names declared on one element and its ancestors | `XmlLimits::max_attribute_value_bytes`, 16 KiB |
| `XmlDecodedNamespaceNameBytes` | Bytes of namespace names that the signature parser can copy after normalization | `XmlLimits::max_bytes`, 1 MiB |
| `XmlNamespaceRedeclarationBytes` | Bytes of prefixes and namespace names that exclusive canonicalization can write again | `XmlLimits::max_bytes`, 1 MiB |

If you upgrade from 0.8.0, these limits apply to received messages and
metadata before signature verification. The reader checks each total
separately. A document can exceed one even when its input fits in 1 MiB.

A namespace name counts toward the decoded total if it contains a quotation
mark or the sender writes it with a reference, literal tab, line feed, or
carriage return. The reader counts it once per element and attribute name
in that namespace. While it is the default namespace, the reader also counts
it once per element in its scope that declares a namespace.

A binding counts toward the repeated declarations when an element uses
it in its name or an attribute name, inherits it from an ancestor, and its
parent does not use it. The reader counts each such binding once per element.

The SOAP reader no longer keeps a copy of the namespace name for each
header entry. The document limits apply to header entries, and the separate
0.8.1 limit on those copies no longer applies.

If a peer exceeds a limit, ask the peer to remove unused declarations or
write names without references where XML permits. For repeated declarations,
ask the peer to group related extensions under a parent that uses the same
prefix if the extension schema allows it. Raising `XmlLimits::max_bytes`
also increases the input size and memory that unverified messages can use.
