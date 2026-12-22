# Check XML characters before issuing identifiers and attributes

An IdP could return a signed HTTP-POST-SimpleSign response that the SP could
not parse. Both `respond_sso` and `initiate_sso` now return `SamlError::Invalid`
before signing on any binding if a value contains a character outside
[XML 1.0 §2.2](https://www.w3.org/TR/xml/#charsets).

Check the subject and attribute `NameID` values, their qualifiers and
`SPProvidedID`, and each attribute's `Name`, `FriendlyName`, and text values.
Correct invalid data at its source. Removing characters from an identifier
can make two accounts share the same identifier.

Attribute queries, NameID mapping, and IdP requests for logout or NameID
management share the identifier check. If you handle XML errors separately,
handle `SamlError::Invalid` for these inputs too.
