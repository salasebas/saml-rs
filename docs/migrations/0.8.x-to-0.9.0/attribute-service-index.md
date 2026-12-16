# Handle invalid attribute service indices

Identity providers previously ignored `AttributeConsumingServiceIndex`.
Both `receive_sso` and `receive_sso_with_resolver` now read the index on an
`AuthnRequest`. A valid request needs no code change.

If a service provider sends a malformed index, have it send an unqualified
attribute with an integer from 0 through 65535, or omit the attribute.

- A value outside the XML Schema `unsignedShort` type now causes
  `SamlError::AuthnRequestRefused` with reason
  `AuthnRequestRefusalReason::MalformedRequest` when the request otherwise
  passes validation. [Answer the refusal](authn-request-content-refusals.md)
  at the requested assertion consumer service.
- A namespace-qualified attribute with this local name now causes
  `SamlError::ProtocolProfile`. No refusal data is available.

A valid index missing from the SP metadata still passes receipt. If you call
`IdentityProvider::attribute_consuming_service`, handle `UnknownIndex`
separately from a match. The application still chooses the attributes to send.
