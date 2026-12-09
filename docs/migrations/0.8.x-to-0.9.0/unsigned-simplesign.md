# Handle unsigned HTTP-POST-SimpleSign messages

These changes affect service providers that receive SSO responses or logout
messages over HTTP-POST-SimpleSign, identity providers that receive an
`AuthnRequest` over it, and applications that match the error for a SimpleSign
message without a `SigAlg` field.

A SimpleSign message without `Signature` is unsigned, whether or not it has a
`SigAlg` field. `SigAlg` is now needed only to verify a present `Signature`.
In 0.8, a SimpleSign message without `SigAlg` returned
`SamlError::MissingSigAlg` before any other check.

- `ServiceProvider::finish_sso` and the unsolicited SSO methods now report the
  status of an unsigned error `Response` with neither `Signature` nor `SigAlg`
  as `SamlError::StatusNotSuccess`, as they already did for an unsigned error
  that kept its `SigAlg`.
- They also report the status of a SimpleSign error `Response` that has no
  `Signature` field and carries an XML signature, after verifying that
  signature as HTTP-POST does. In 0.8 it returned `SamlError::MissingSigAlg`,
  or `SamlError::SignatureMissing` when it kept its `SigAlg`.
- A successful SimpleSign `Response` and a SimpleSign `LogoutRequest` or
  `LogoutResponse` with neither field now return `SamlError::SignatureMissing`.
  They are still rejected.
- `IdentityProvider::receive_sso` now reads a SimpleSign `AuthnRequest`
  without `Signature` as HTTP-POST, with or without `SigAlg`, and applies its
  request signature policy.
- A message with `Signature` and no `SigAlg` now returns
  `SamlError::MissingBindingParameter { name: "SigAlg" }`, as
  [Fix compile errors](compile-errors.md#16-match-the-samlerror-variant-the-crate-returns)
  describes.

If your application matched `SamlError::MissingSigAlg` to detect an unsigned
SimpleSign message, match `SamlError::SignatureMissing` instead, and handle
`StatusNotSuccess` for an unsigned SSO error response.

An identity provider never gets `SignatureMissing` for an unsigned SimpleSign
`AuthnRequest`: `receive_sso` returns the request with
`MessageAuthentication::Unauthenticated`, or, when a signed request is
required, `SamlError::AuthnRequestRefused` with the reason
`AuthnRequestRefusalReason::Unsigned`, which
[Send SAML errors when an SP omits a required request signature](authn-request-refusals.md)
shows how to answer.
