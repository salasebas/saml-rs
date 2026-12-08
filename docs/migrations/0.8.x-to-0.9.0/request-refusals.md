# Send SAML responses for refused requests

[How to upgrade from 0.8 to 0.9](README.md)

## Single Logout

When `receive_slo` authenticates a request with a newer version, it can now
return `SamlError::LogoutRequestRefused` in place of a protocol profile
error. If your SP or IdP maps every receive error to a local page or SOAP
fault, add an arm for that variant.
Pass its `refusal` to `respond_slo_refusal` with the same peer descriptor
and `RespondSlo` options you use for `respond_slo`. Send the resulting
`Outbound<LogoutResponse>` on the selected binding.

The response echoes the request's RelayState on browser bindings and includes
the subordinate status when required by the request version.

`receive_slo` also returns this refusal, with a `Requester` status, for an
authenticated request without `Version`, with a `Version` that is not a
`major.minor` number such as `2`, without a UTC `IssueInstant`, with a
`NotOnOrAfter` that is not a UTC `xs:dateTime`, or without exactly one direct
`BaseID`, `NameID`, or `EncryptedID`, and, over SOAP, for one without `ID`. Before, these requests returned
`SamlError::ProtocolProfile`, before the signature was checked, and you had no
response to send. It also returns this refusal for an authenticated request
with a `SessionIndex` that is empty or has only XML whitespace, which before
returned `SamlError::Invalid` after the signature was checked. A SOAP response to a request without `ID` has no
`InResponseTo`. Read `refusal.reason()` to tell
`LogoutRequestRefusalReason::MalformedRequest` from `VersionMismatch`, and
`refusal.content_error()` for the error that `receive_slo` returned before.

```rust
// Before: the request was rejected, and nothing answered the peer.
match sp.receive_slo(&idp, inbound, validation) {
    Ok(request) => end_sessions_and_respond(request),
    Err(SamlError::ProtocolProfile(message)) => render_logout_error(&message),
    Err(error) => render_logout_error(&error.to_string()),
}

// After: an authenticated malformed request carries a LogoutResponse to send.
match sp.receive_slo(&idp, inbound, validation) {
    Ok(request) => end_sessions_and_respond(request),
    Err(SamlError::LogoutRequestRefused { refusal, .. }) => {
        if let Some(error) = refusal.content_error() {
            log::warn!("refused logout request: {error}");
        }
        send(sp.respond_slo_refusal(&idp, &refusal, RespondSlo::post())?)
    }
    Err(error) => render_logout_error(&error.to_string()),
}
```

These requests still return an error:

- A request that is not authenticated, not from the peer, or sent to another
  endpoint. The signature check now runs first, so an unsigned malformed
  browser request returns `SamlError::SignatureMissing`.
- A request whose `Version` declares a major version below 2.
- A request whose `NotOnOrAfter` has passed, or that the runtime clock cannot
  represent, such as a leap second.
- A request without `ID` over HTTP-Redirect, HTTP-POST, or
  HTTP-POST-SimpleSign, because nothing would tie the response to the
  request.
- A request with the asynchronous marker, through `receive_slo_with_async`,
  because the initiator expects no `LogoutResponse`.

## Name identifier management

If your handler catches `TimeWindowInvalid` for
`ManageNameIdRequestIssueInstant`, handle a refused receipt. Match
`NameIdManagementReceipt::Refused` over SOAP or
`NameIdManagementRedirectReceipt::Refused` over HTTP-Redirect. Read
`NameIdManagementRefusal::RequestAgeOutsideWindow` from `refused.reason()`
and send `refused.response()` as you would for an undecryptable identifier.

## Response versions

Single Logout, NameID Management, and Artifact Resolution use a 2.0
`VersionMismatch` for an unsupported version such as 2.1. For a newer
major version such as 3.0, the response includes `RequestVersionTooHigh`.
A declared version below 2.0 returns `SamlError::ProtocolProfile`
because a 2.0 responder cannot emit a response for that version.
