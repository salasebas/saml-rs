# Handle attributes in a namespace and namespace declarations

saml-rs now reads each attribute of a received SAML message by its namespace
and local name. A SAML protocol or assertion attribute is in no namespace, so
only the unprefixed attribute supplies its value:

- A namespace declaration is not an attribute. `xmlns:NotOnOrAfter="..."` on
  `Conditions` binds the prefix `NotOnOrAfter` and supplies no
  `NotOnOrAfter` value.
- A prefixed attribute is another attribute. `x:NameQualifier="..."` on a
  `NameID` supplies no `NameQualifier`.

This applies to every typed receive operation of both roles and on every
binding, including decrypted content. It covers the values returned by
`SsoSession`, `AuthnStatement`, `NameId`, `AuthnRequest`, `NameIdPolicy`,
`RequestedAuthnContext`, and `LogoutRequest`, and the values that the time,
replay, and correlation checks compare.

In 0.8.0, the DOM listed namespace declarations and prefixed attributes
under their local names, and the first one in document order supplied the
value. Exclusive canonicalization leaves an unused namespace declaration out
of the signed bytes, so a declaration added to a signed message changed the
value read without breaking the signature. For example, a declaration could
extend `Conditions` `NotOnOrAfter`, `AuthnStatement` `SessionNotOnOrAfter`,
or a `LogoutRequest` `NotOnOrAfter`, or replace an `AuthnRequest`
`AssertionConsumerServiceURL`.

Since 0.8.1, a `ds:Reference` that names a prefixed attribute such as `x:ID`
covers no element. In 0.8.0, such a reference covered the element when the prefixed
attribute came before `ID`. For a SOAP logout message, for a message received
over a browser binding, and for its plaintext assertions, the protocol profile
runs first: it refuses
a SAML element that writes `ID` with a prefix, with
`SamlError::ProtocolProfile`, before any signature is verified. A decrypted
assertion goes through the same check once it is decrypted, which can come
after the `Response` signature is verified. When the verified signatures
together leave the content that an operation requires uncovered, the
operation returns `SamlError::SignedReferenceMismatch`, or
`SamlError::PotentialWrappingAttack` for a response with more than one
assertion. A signature whose references
cover nothing else is left out of `SsoSession::verified_xml_signatures`. A namespace declaration
whose prefix is `ID` no longer makes a signed message fail with
`SignedReferenceMismatch`.

No code change is needed. A prefixed attribute never supplies a SAML value.
When a peer writes a required attribute only with a prefix, the attribute is
missing and the message is refused. When it writes an optional one only with
a prefix, such as `ext:FriendlyName` on an `Attribute`, the value is absent.
Ask that peer to send the SAML attribute without a prefix.
