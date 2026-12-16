# Update operation options and NameID management

[Upgrade guide](README.md)

## Rename options and remove generation switches

| Before | After |
| --- | --- |
| `StartSso::is_passive(value)` | `StartSso::passive(value)` |
| `StartSso::assertion_consumer_service_index(index)` | `StartSso::acs_index(index)` |
| `idp.remember_identity_provider(options)` | `idp.common_domain_cookie(options)`. You still write the cookie. |
| `StartNameIdManagement::redirect()` | `StartNameIdManagement::new()` |
| `ReceiveNameIdManagement::redirect()` | `ReceiveNameIdManagement::new()` |
| `RespondNameIdManagement::redirect()` | `RespondNameIdManagement::new()` |
| `ReceivedNameIdManagement` | `NameIdManagementReceipt` |
| `ReceivedNameIdManagementRedirect` | `NameIdManagementRedirectReceipt` |

Remove `apply_web_browser_sso_generation_rules()` and
`apply_single_logout_generation_rules()` from start and response options.
All bindings enforce these rules. Transient requests omit `AllowCreate`.

Successful browser SSO responses include an `AuthnStatement` and, when the
IdP advertises logout, a session index. Supply `SsoAssertion::authn_context`
if known. Always pass the original authentication time to
`SsoAssertion::new`. The context defaults to
`unspecified`. Send a failure response if you cannot satisfy an exact
`RequestedAuthnContext`, required `SPNameQualifier`, or strong subject
match. An incompatible assertion returns `SamlError::Invalid`.

## Choose endpoints and encryption keys

Remove `allow_http_single_logout()` and `allow_http_name_id_management()`.
For browser logout and NameID management, both roles select the first HTTPS
endpoint for the binding. Without HTTPS, they use the first endpoint,
**even over HTTP**. Call `require_https()` to reject HTTP with
`SamlError::ProtocolProfile`. An invalid first URL can return `SamlError::Invalid`.

Requests use `Location`. Replies use `ResponseLocation` when available.
Check that the selected HTTPS endpoint supports asynchronous logout if you
call `start_async_slo`.

SOAP still uses the first endpoint for its binding. Enforce HTTPS in the
SOAP client. Pass `IdentifierEncryptionPolicy` and `SoapChannel` directly
to `start_name_id_management`. Restrict the options above and any
`RelayState`, even an empty one, to Redirect for NameID management.

With `EncryptIdentifiers`, publish the encryption certificate on the role
that lists the selected `SingleLogoutService` or `ManageNameIDService`.
A certificate on another role no longer prevents `SamlError::MissingMetadata`.

## Reply on the same channel

Mixing SOAP and browser bindings returns `SamlError::UnsupportedBinding`.
For SOAP, use `RespondSlo::soap()` and return `response.soap_response()?`,
or return the `SoapResponse` from `respond_name_id_management` on the same
exchange. For browser logout, use Redirect, POST, or SimpleSign as supported
by the peer. For NameID management over Redirect, send the browser to
the returned `redirect_url()`.

Remove `RespondSlo::status` and `RespondNameIdManagement::status`. Pass
`&Status` after the request. Neither operation assumes success.

```diff
-sp.respond_slo(&idp, &request, RespondSlo::redirect().status(status))?
+sp.respond_slo(&idp, &request, &status, RespondSlo::redirect())?
-sp.respond_name_id_management_redirect(&idp, &request, RespondNameIdManagement::redirect())?
+sp.respond_name_id_management_redirect(&idp, &request, &status, RespondNameIdManagement::new())?
```

Use `Status::success()` only after the operation succeeds.

- At the SP, invalidate the requested sessions established by the IdP.
- At the IdP, end the principal's session. If another participant has
  not confirmed logout, add `SubordinateStatusCode::partial_logout()`
  with `with_subordinate`.
- For NameID management, apply the change. For an unknown identifier,
  use `Status::requester()` or `Status::responder()`, optionally with
  `SubordinateStatusCode::unknown_principal()`.

Otherwise send an error status. Build NameID management statuses locally.
A received subordinate code can be relative, which now returns
`SamlError::Invalid` on send. Validate custom absolute URIs with
`SubordinateStatusCode::try_new`.

Leave `RespondSlo::status_message` unset if you have no text. An empty
string omits the element. XML whitespace alone returns `SamlError::Invalid`
for both `respond_slo` and `respond_slo_refusal`.

## Send NameID management refusals

Match `Request` and `Refused` on both receipt types. For `Refused`, send
`refused.response()`. Keep a wildcard arm when matching `refused.reason()`.

- `MalformedRequest` replaces `ProtocolProfile` for authenticated requests
  with malformed or misordered identifier and change elements, missing or
  malformed `Version`, or missing or non-UTC `IssueInstant`. Read
  `content_error()` for details. The response carries `Requester`. Malformed
  requests get the same refusal before replay checks.
- A missing or invalid `xs:NCName` request ID produces the same SOAP refusal
  without `InResponseTo`. Redirect still returns an error. Authentication,
  peer, destination, schema validator, and pre-2.0 version failures remain
  errors.
- On SOAP, an IdP with a decryption credential but no crypto provider now
  returns `DecryptionUnavailable` with `Responder` for encrypted identifiers.
  `decryption_error()` reports `Unsupported`. Enable a crypto provider.
  Without a credential, expect `MissingKey` with `Requester` and
  `UndecryptableIdentifier` or `UndecryptableNewIdentifier`.
