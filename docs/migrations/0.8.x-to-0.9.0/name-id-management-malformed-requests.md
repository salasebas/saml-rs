# Answer malformed name identifier management requests

If you receive `ManageNameIDRequest` messages,
`IdentityProvider::receive_name_id_management` and
`receive_name_id_management_redirect` on both providers now return
`NameIdManagementReceipt::Refused` with
`NameIdManagementRefusal::MalformedRequest` for an authenticated request
whose identifier and change do not follow `ManageNameIDRequestType`. For
example, the request has no `Terminate` or `NewID`, has two identifiers, or
has elements out of schema order. They also refuse an authenticated request
without `Version`, with a `Version` that is not a `major.minor` number such
as `2`, or without a UTC `IssueInstant`, and, over SOAP, a request without
`ID` or whose `ID` is not an `xs:NCName`. A SOAP response to such a request
has no `InResponseTo`.
Before, these methods returned `SamlError::ProtocolProfile`, and you answered
with a SOAP fault or not at all.

The refusal carries a `ManageNameIDResponse` with a `Requester` status, as
Profiles §4.5.3.2 requires for an error. `RefusedNameIdManagement::content_error`
returns the error that the methods returned before.

To upgrade, send `refused.response()` as you do for the other refusals.
`NameIdManagementRefusal` is `#[non_exhaustive]`, so a `match` on
`refused.reason()` already has a wildcard arm. Add a `MalformedRequest` arm
if you handle that reason apart from the others.

These requests still return an error:

- A request that is not authenticated, not from the peer, or sent to another
  endpoint.
- A request whose `Version` declares a major version below 2, which no SAML
  2.0 response can answer.
- An HTTP-Redirect request without `ID`, or whose `ID` is not an
  `xs:NCName`, because its response must name the request in `InResponseTo`.
- A request that a configured `SchemaValidator` rejects. The validator runs
  before these checks.
- A repeated request `ID` that the replay cache holds. A malformed request is
  refused before replay detection on both bindings, so a repeated one is
  refused again.
