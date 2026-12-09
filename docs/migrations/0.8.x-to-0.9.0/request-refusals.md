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
returned `SamlError::Invalid` after the signature was checked. Over SOAP, it
also returns this refusal for an authenticated request whose `ID` is not an
`xs:NCName`, such as `1abc` or a UUID that starts with a digit. Before,
`receive_slo` returned `Ok` for such a request, and `respond_slo` then
returned `SamlError::ProtocolProfile` after you had ended the sessions. With a
decryption key configured, it also returns this refusal when a configured key decrypts the request's
`EncryptedID` and it holds something other than one `NameID`, `BaseID`, or
`Assertion`, or the decrypted identifier fails the protocol checks or your
`SchemaValidator`, or when the `EncryptedID` does not hold one `EncryptedData`
followed only by `EncryptedKey`. These requests returned
`SamlError::ProtocolProfile` or your validator's error. The refusal comes
after the request `ID` is stored, so a resent request returns
`SamlError::ReplayDetected`. A
decrypted `Assertion` now produces a received request whose `name_id()`
returns `None`, as for a `BaseID`. A SOAP
response to a request without an `xs:NCName` `ID` has no `InResponseTo`. Read `refusal.reason()` to tell
`LogoutRequestRefusalReason::MalformedRequest` from `VersionMismatch`, and
`refusal.content_error()` for the error that `receive_slo` returned before.

```rust,ignore
// Before: the request was rejected, and nothing answered the peer.
match sp.receive_slo(&idp, inbound, validation) {
    Ok(request) => end_sessions_and_respond(request),
    Err(SamlError::ProtocolProfile(message)) => render_logout_error(&message),
    Err(error) => render_logout_error(&error.to_string()),
}
```

```rust
# use saml_rs::{
#     IdpDescriptor, Inbound, LogoutRequest, LogoutResponse, Outbound, Received, RespondSlo, SamlError,
#     SamlValidationContext, ServiceProvider,
# };
# mod log { pub(crate) use std::{eprintln as error, eprintln as warn}; }
# struct HttpResponse;
# fn end_sessions_and_respond(request: Received<LogoutRequest>) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn send(outbound: Outbound<LogoutResponse>) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn render_logout_error(message: &str) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn receive(
#     sp: ServiceProvider,
#     idp: IdpDescriptor,
#     inbound: Inbound<LogoutRequest>,
#     validation: SamlValidationContext<'_>,
# ) -> Result<HttpResponse, SamlError> {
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
# }
```

`receive_slo` also refuses two more requests this way:

- An authenticated request received at or after its `NotOnOrAfter`, after
  the clock-skew allowance. The reason is
  `LogoutRequestRefusalReason::Expired` and the status is `Requester` with
  `RequestDenied`. In 0.8, `receive_slo` returned
  `SamlError::TimeWindowInvalid` with
  `TimeWindowField::LogoutRequestNotOnOrAfter`.
- A SOAP request whose present signature does not verify, when the
  `SoapChannel` attests mutual authentication and integrity, the request's
  `Issuer` names the peer, any `Destination` names this endpoint, and its
  `Version` declares major version 2 or no `major.minor` version. The reason is
  `LogoutRequestRefusalReason::RequestDenied` and the status is `Requester`
  with `RequestDenied`. In 0.8, `receive_slo` returned the signature error.
  `refusal.signature_error()` now says why the signature did not verify.

```rust,ignore
// Before: an expired request or a SOAP request with a broken signature
// returned an error, and nothing answered the peer.
match idp.receive_slo(&sp, BrowserInput::soap_with_channel(body, channel), validation) {
    Ok(request) => end_sessions_and_respond(request),
    Err(SamlError::TimeWindowInvalid { .. }) => http_500_soap_fault(),
    Err(SamlError::SignatureVerification { reason }) => {
        log::warn!("bad logout signature: {reason:?}");
        http_500_soap_fault()
    }
    Err(_) => http_500_soap_fault(),
}
```

```rust
# use saml_rs::{
#     IdentityProvider, Inbound, LogoutRequest, LogoutResponse, Outbound, Received, RespondSlo, SamlError,
#     SamlValidationContext, SoapChannel, SoapFaultCode, SpDescriptor,
# };
# mod log { pub(crate) use std::{eprintln as error, eprintln as warn}; }
# struct HttpResponse;
# fn end_sessions_and_respond(request: Received<LogoutRequest>) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn send(outbound: Outbound<LogoutResponse>) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn soap_fault(code: SoapFaultCode) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn receive(
#     idp: IdentityProvider,
#     sp: SpDescriptor,
#     body: String,
#     channel: SoapChannel,
#     validation: SamlValidationContext<'_>,
# ) -> Result<HttpResponse, SamlError> {
// After: both carry a LogoutResponse to send as the HTTP 200 SOAP reply.
match idp.receive_slo(&sp, Inbound::soap(body, channel), validation) {
    Ok(request) => end_sessions_and_respond(request),
    Err(SamlError::LogoutRequestRefused { refusal, .. }) => {
        if let Some(error) = refusal.signature_error() {
            log::warn!("bad logout signature: {error}");
        }
        send(idp.respond_slo_refusal(&sp, &refusal, RespondSlo::soap())?)
    }
    Err(SamlError::SignatureVerification { .. }) => soap_fault(SoapFaultCode::Client),
    Err(error) => soap_fault(SoapFaultCode::Server),
}
# }
```

These requests still return an error:

- A request that is not authenticated, not from the peer, or sent to another
  endpoint. The signature check now runs first, so an unsigned malformed
  browser request returns `SamlError::SignatureMissing`.
- A request whose `Version` declares a major version below 2.
- A request whose `NotOnOrAfter` the runtime clock cannot represent, such as
  a leap second.
- A SOAP request whose signature does not verify and that arrives on a channel
  that does not attest the peer, is not from the peer, is sent to another
  endpoint, or declares a major version other than 2, and one whose signature
  this build cannot verify.
- A request without `ID`, or whose `ID` is not an `xs:NCName`, over
  HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign, because nothing would
  tie the response to the request. It returns `SamlError::ProtocolProfile`
  before the request reaches the replay cache. In 0.8, `receive_slo` returned
  `Ok` for an `ID` that is not an `xs:NCName`, and `respond_slo` failed.
- A request with the asynchronous marker, through `receive_slo_with_async`,
  because the initiator expects no `LogoutResponse`. An expired one still
  returns `SamlError::TimeWindowInvalid`.
- A request whose `EncryptedID` exceeds `max_decryption_work` or an XML limit
  when decrypted, which returns `SamlError::LimitExceeded`, or a local
  decryption key that fails to load.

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
