# Handle requests whose `ID` cannot be written as `InResponseTo`

If you answer artifact resolution, name identifier management, or single
logout requests, a request whose `ID` is not an `xs:NCName`, such as
`1bad:id` or a UUID that starts with a digit, no longer gets that `ID` back
as `InResponseTo`. `StatusResponseType` declares `InResponseTo` as an
`xs:NCName`, but 0.8 copied the `ID` into the artifact resolution and name
identifier management responses anyway, and accepted a `LogoutRequest` that
`respond_slo` could not answer. `ID` values surrounded by XML
whitespace are still written as `InResponseTo`, and `respond_slo` now
writes them too, where 0.8 returned an error.

- `IdentityProvider::answer_artifact_resolve` answers such a request with
  status `Requester`, without `InResponseTo` and without the message, as
  [Handle a malformed request](artifact-resolve-answers.md#handle-a-malformed-request)
  describes. The artifact stays outstanding.
- `IdentityProvider::receive_name_id_management` and
  `respond_name_id_management` write their SOAP response without
  `InResponseTo`. The response returns on the request's HTTP exchange.
- `receive_name_id_management_redirect` on both providers returns
  `SamlError::ProtocolProfile` for such a request, before it reaches the
  replay cache and before you apply the change. In 0.8 it returned the
  request, and `respond_name_id_management_redirect` wrote its `ID` as
  `InResponseTo`. An HTTP-Redirect response reaches the requester through
  the user agent, and without `InResponseTo` nothing ties it to the request.
- `receive_slo` on both providers refuses such a `LogoutRequest` before you
  end any session: over SOAP with a `Requester` refusal without
  `InResponseTo`, and over HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign
  with `SamlError::ProtocolProfile`, as
  [Send SAML responses for refused requests](request-refusals.md) describes.

The other receive methods still accept such a request when they would not
refuse it, and service providers still accept responses and assertions with
such an `ID`.

To upgrade, send the SOAP answers as you send the others. Over
HTTP-Redirect, handle the error as you handle the other errors of each
method: send no response, or show the user an error page.
