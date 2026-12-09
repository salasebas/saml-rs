# Handle unsigned HTTP-POST-SimpleSign messages

These changes affect service providers that receive SSO responses over
HTTP-POST-SimpleSign, both roles when they receive logout messages over it,
identity providers that receive an `AuthnRequest` over it, and applications
that match the error for a SimpleSign message without a `SigAlg` field.

A SimpleSign message without `Signature` carries no SimpleSign signature,
whether or not it has a `SigAlg` field, and is processed as HTTP-POST.
`SigAlg` is now needed only to verify a present `Signature`. In 0.8, a
SimpleSign message without `SigAlg` returned `SamlError::MissingSigAlg` before
any other check.

- `ServiceProvider::finish_sso` and the unsolicited SSO methods now report the
  status of an unsigned error `Response` with neither `Signature` nor `SigAlg`
  as `SamlError::StatusNotSuccess`, as they already did for an unsigned error
  that kept its `SigAlg`.
- They verify the XML signatures of any other SimpleSign `Response` without
  `Signature` as HTTP-POST does. An error `Response` then reports its status.
  A successful `Response` establishes a session when an XML signature covers
  the `Response` or each assertion and meets your `AssertionSignaturePolicy`
  and `ResponseSignaturePolicy`. Like an HTTP-POST `Response`, it requires
  `ReplayPolicy::RequireCache`, and returns `SamlError::ReplayCacheRequired`
  under `ReplayPolicy::NoCache`. In 0.8 both returned
  `SamlError::MissingSigAlg`, or `SamlError::SignatureMissing` when they kept
  their `SigAlg`.
- `receive_slo` and `finish_slo` at both roles accept a SimpleSign
  `LogoutRequest` or `LogoutResponse` without `Signature` when a verified XML
  signature covers it. In 0.8 it returned `SamlError::MissingSigAlg`, or
  `SamlError::SignatureMissing` when it kept its `SigAlg`.
- A successful SimpleSign `Response`, or a SimpleSign `LogoutRequest` or
  `LogoutResponse`, without `Signature` and without an XML signature now
  returns `SamlError::SignatureMissing`. It is still rejected. Under
  `ResponseSignaturePolicy::RequireSigned`, a successful `Response` signed
  only on its assertions returns `SamlError::SignedReferenceMismatch`, as on
  HTTP-POST.
- `IdentityProvider::receive_sso` now reads a SimpleSign `AuthnRequest`
  without `Signature` as HTTP-POST, with or without `SigAlg`, and applies its
  request signature policy.
- A message with `Signature` and no `SigAlg` now returns
  `SamlError::MissingBindingParameter { name: "SigAlg" }`, as
  [Fix compile errors](compile-errors.md#16-match-the-samlerror-variant-the-crate-returns)
  describes.

A SimpleSign `Response` processed as HTTP-POST gets the protection of an
HTTP-POST `Response`. No signature binds its `RelayState`, and an assertion
signature alone leaves the `Response` fields unauthenticated. `finish_sso`
still requires the `RelayState` of the pending request. To refuse a
successful `Response` that no signature covers as a whole, set
`ResponseSignaturePolicy::RequireSigned`: a SimpleSign `Signature` meets it.
To require the SimpleSign `Signature` itself, refuse a session whose
`SsoSession::binding_signature_algorithm_uri()` returns `None`.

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
