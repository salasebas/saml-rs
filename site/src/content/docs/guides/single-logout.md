---
title: "Single Logout"
description: "End a session that a typed SSO flow already created. You have an `SsoSession` and a peer that advertises a `SingleLogoutService`."
---

End a session that a typed SSO flow already created. You have an `SsoSession` and a peer that advertises a `SingleLogoutService`.

Select the peer with `sp.identity_provider(&idp)` or `idp.service_provider(&sp)`. Both roles can call `logout`, `receive_logout`, `respond_logout`, and `finish_logout`. Your application owns the session store and coordinates logout across peers.

## Separate browser routes

By default, both roles receive requests and responses at the same URL. To keep separate routes, pass an endpoint like this to `slo_endpoint` on `SpConfigBuilder` or `IdpConfigBuilder`.

```rust
# use saml_rs::{SamlError, SloEndpoint};
# fn example() -> Result<(), SamlError> {
let endpoint = SloEndpoint::redirect("https://sp.example.com/logout/request")?
    .with_response_location("https://sp.example.com/logout/response")?;
# Ok(())
# }
```

Publish the updated metadata. Route requests at `Location` to `receive_logout` and responses at `ResponseLocation` to `finish_logout`. HTTP-POST and HTTP-POST-SimpleSign support the same option. SOAP replies stay on the original exchange.

## Service provider

For HTTP-POST, configure `SpConfigBuilder::slo_endpoint` with `SloEndpoint::post`. For HTTP-Redirect, use `ServiceProvider::builder` with `.slo_redirect(url)`.

1. Select the IdP that issued the assertion and choose its logout binding.
2. Store `logout.pending` with the browser session and send `logout.outbound` to the browser.
3. When the identity provider answers, pass the pending request and your validation settings to `finish_logout`.

```rust
# use saml_rs::{
#     FormField, IdpDescriptor, PendingLogoutRequest, PendingLogoutRequestSnapshot,
#     SamlValidationContext, ServiceProvider, SsoSession,
# };
# fn store_with_session(snapshot: PendingLogoutRequestSnapshot) {}
# fn load_snapshot() -> PendingLogoutRequestSnapshot { unimplemented!() }
# fn log_out(
#     sp: ServiceProvider,
#     idp: IdpDescriptor,
#     session: SsoSession,
#     response_fields: Vec<FormField>,
#     validation: SamlValidationContext<'_>,
# ) -> Result<(), Box<dyn std::error::Error>> {
let provider = sp.identity_provider(&idp);
let logout = provider.logout(&session).post()?;
store_with_session(logout.pending.snapshot());

let pending = PendingLogoutRequest::from_snapshot(load_snapshot())?;
let completed = provider.finish_logout(&pending, validation).post(response_fields)?;
let status = completed.response().status();
# Ok(()) }
```

For HTTP-Redirect, send the request with `.redirect()?` and pass the raw response query to `.redirect(query)?`. Both bindings require a logout subject and check that the session issuer matches the selected IdP. To set a reason, call `.reason(uri)` before you choose the binding. For a separately stored `LogoutSubject`, use `start_slo` with `StartSlo`.

With the `serde` feature, the snapshot serializes to JSON for your session store. The SP trusts the snapshot to identify the pending request, so keep it on the server or authenticate it when the browser carries it. The stored format is in [Cargo features](../reference/features.md#serialize-pending-snapshots-with-serde).

If you index pending logouts by RelayState, build `let input = Inbound::post(response_fields);` before lookup. For a Redirect response, use `Inbound::redirect(query)` with the original query. Use `input.unverified_relay_state()?` only to find the pending request. Pass the same `input` to `finish_slo` for verification and correlation.

The service provider includes at least one session index and signs the request. It sends the browser to the identity provider's first `https` logout URL for the binding, or to the first one when none is `https`. To refuse an `http` logout URL, use `provider.logout(&session).require_https().post()?`.

### Let the IdP present the result

Use `ServiceProvider::start_async_slo` when the selected IdP endpoint supports
the [OASIS Asynchronous Single Logout extension](https://docs.oasis-open.org/security/saml/Post2.0/saml-async-slo/v1.0/saml-async-slo-v1.0.html).
Call `sp.async_slo_support(&idp, &options)?` with the same `StartSlo` options you plan to send.
`Some(true)` means the endpoint advertises support. For `Some(false)`, use ordinary logout.
`None` means the IdP omitted the attribute. You can still use asynchronous logout
if you confirmed support out of band. The IdP handles
logout and presents its result to the user.

```rust
# use saml_rs::{IdpDescriptor, ServiceProvider, SsoSession, StartSlo};
# fn log_out(sp: ServiceProvider, idp: IdpDescriptor, session: SsoSession) -> Result<(), Box<dyn std::error::Error>> {
let subject = session
    .logout_subject()
    .ok_or("session has no logout subject")?;
let outbound = sp.start_async_slo(&idp, &subject, StartSlo::redirect())?;
let url = outbound.redirect_url()?;
# Ok(()) }
```

For HTTP-POST, use `StartSlo::post()`. For HTTP-POST-SimpleSign, use
`StartSlo::simple_sign()`. Both return a form through `outbound.post_form()?`.
After building the request, end the local application session.
Then redirect the browser to `url` or return the page of
`post_form()?.to_html_document()`.
This flow ends at dispatch for the SP. It returns no pending state for
`finish_slo`.

### Receive a logout from the IdP

When the SP accepts a sign-in, store `session.issuer()` and the value from
`session.logout_subject()` with the application session. Keep the full `NameID`
and every `SessionIndex` in the subject.

Verify the logout request with `receive_logout`. For each
candidate in your session store, pass the issuer and subject from that
candidate's accepted sign-in to `matches_sp_session`.

```rust
# use saml_rs::{EntityId, FormField, IdpDescriptor, LogoutSubject, SamlError, SamlValidationContext, ServiceProvider};
# fn invalidate_session(session_key: &str) -> Result<(), SamlError> { unimplemented!() }
# fn receive(
#     sp: ServiceProvider,
#     idp: IdpDescriptor,
#     request_fields: Vec<FormField>,
#     validation: SamlValidationContext<'_>,
#     stored_assertion_issuer: EntityId,
#     stored_logout_subject: LogoutSubject,
#     session_key: &str,
# ) -> Result<(), SamlError> {
let received = sp.identity_provider(&idp).receive_logout(validation).post(request_fields)?;
if received.matches_sp_session(&stored_assertion_issuer, &stored_logout_subject) {
    invalidate_session(session_key)?;
}
# Ok(()) }
```

With no `SessionIndex`, the request can match every session with the same
assertion issuer and `NameID`. Use the same check for each candidate. A `BaseID`
or an identifier that could not be decrypted gives no match. Use
`respond_logout` to report the outcome after processing every
candidate. Answer a request without a `NameID` with the status you give one
whose `NameID` names no session, on both roles. The signer of a request need
not be the party that encrypted its `EncryptedID`, so a different answer would
tell it whether a plaintext it cannot read is well-formed. When every peer
encrypts with AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to
`CbcDecryptionPolicy::Reject` to refuse CBC ciphertext before it is decrypted.

Use `OutstandingLogout` during SSO to check an assertion that arrives after a
logout request. Build the record from the issuer, full `NameID`, session
indexes, and `NotOnOrAfter` of the same authenticated request. After
`finish_login(&pending)` or `accept_unsolicited_login()`, call
`.outstanding_logouts(&records)` with all records for the IdP. An unexpired
match rejects the sign-in and records the assertion ID in the replay cache.
For a custom validation context, use `finish_sso_with_outstanding_logout`
or `accept_unsolicited_sso_with_outstanding_logout`.

## Identity provider

1. Call `receive_logout(validation).post(request_fields)` with all the fields from the posted `LogoutRequest`.
2. Use the authenticated requester, the principal identifier, and any `SessionIndex` values to determine the affected sessions and their participants. Keep the full `NameID` you issued to each SP, including its qualifiers, and the corresponding session indexes.
3. Attempt logout for the other participants using a binding each one supports. Skip the initiating SP. Use `logout` and `finish_logout` for each peer. Continue with the other participants if an exchange fails. An inbound SOAP request constrains propagation to a synchronous binding that can run without the browser.
4. End the matching local sessions. Call `respond_logout` with a `Status` that reflects the local outcome and any missing confirmations.

Profiles §4.4.3.2 requires the IdP to determine the affected sessions. Core §3.7.3.2 recommends propagating logout before ending the local session. When the IdP responds to the initiating SP, the top-level status reports the IdP's own result. Use `Status::success()` if it ended the local session or an error such as `Status::responder()` if it could not. If an applicable participant could not be contacted or failed to confirm logout, add `SubordinateStatusCode::partial_logout()` with `Status::with_subordinate`. [Single Logout rules](../reference/conformance/single-logout.md#session-authority-application-duties)

The response carries the exact `RelayState` that arrived with the request. The IdP can answer over any front-channel binding the SP publishes. Choose the binding that delivered the response when you call `finish_logout`.

```rust
# use saml_rs::{
#     FormField, IdentityProvider, LogoutRequest, Received,
#     SamlError, SamlValidationContext, SpDescriptor, Status,
# };
# fn logout_status_for(request: &Received<LogoutRequest>) -> Result<Status, SamlError> { unimplemented!() }
# fn answer(
#     idp: IdentityProvider,
#     sp: SpDescriptor,
#     request_fields: Vec<FormField>,
#     validation: SamlValidationContext<'_>,
# ) -> Result<(), SamlError> {
let peer = idp.service_provider(&sp);
let logout_request = peer.receive_logout(validation).post(request_fields)?;
let status = logout_status_for(&logout_request)?;
let logout_response = peer.respond_logout(&logout_request, &status).post()?;
# Ok(()) }
```

`logout_status_for` is application code that determines the affected sessions,
propagates the logout, ends the local sessions, and builds the status. When the
initiating SP is the only participant and local logout succeeds, return
`Status::success()`.

Propagation over HTTP-Redirect or HTTP-POST sends the browser to each other
participant, so `respond_logout` runs several HTTP requests after `receive_logout`.
Keep the `Received<LogoutRequest>` across them as the identity provider keeps
an `AuthnRequest` across a login, in
[Keep the request while the user signs in](identity-provider-sso.md#keep-the-request-while-the-user-signs-in).
When you call `receive_logout` again, the stored time also keeps the request
inside its `NotOnOrAfter`.

### Receive asynchronous logout

Use `IdentityProvider::receive_slo_with_async` on an IdP endpoint that supports
asynchronous logout over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign.
The method verifies the request before it looks for the extension.

```rust
# use saml_rs::{
#     EntityId, FormField, IdentityProvider, LogoutRequest, LogoutResponse, NameId, Outbound, Received,
#     SamlValidationContext, SessionIndex, SpDescriptor, Status,
# };
# type SamlError = saml_rs::SamlError;
# struct HttpResponse;
# struct Outcome;
# fn logout_status_for(request: &Received<LogoutRequest>) -> Result<Status, SamlError> { unimplemented!() }
# fn end_sessions(requester: &EntityId, name_id: Option<&NameId>, session_indexes: &[SessionIndex]) -> Outcome {
#     unimplemented!()
# }
# fn render_logout_result(outcome: Outcome) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn render_logout_failure(error: SamlError) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn send_post(outbound: Outbound<LogoutResponse>) -> Result<HttpResponse, SamlError> { unimplemented!() }
# fn answer(
#     idp: IdentityProvider,
#     sp: SpDescriptor,
#     request_fields: Vec<FormField>,
#     validation: SamlValidationContext<'_>,
# ) -> Result<HttpResponse, SamlError> {
use saml_rs::{IdpLogoutAction, Inbound, RespondSlo, SamlError};

match idp.receive_slo_with_async(&sp, Inbound::post(request_fields), validation) {
    Ok(IdpLogoutAction::CompleteLocally(request)) => {
        let outcome = end_sessions(request.issuer(), request.name_id(), request.session_indexes());
        render_logout_result(outcome)
    }
    Ok(IdpLogoutAction::Respond(request)) => {
        let status = logout_status_for(&request)?;
        send_post(idp.respond_slo(&sp, &request, &status, RespondSlo::post())?)
    }
    Err(SamlError::LogoutRequestRefused { refusal, .. }) => {
        send_post(idp.respond_slo_refusal(&sp, &refusal, RespondSlo::post())?)
    }
    Err(error) => render_logout_failure(error),
}
# }
```

In the local branch, look up sessions associated with the requesting SP and
use the full `NameID` and the supplied session indexes to select which sessions
to end. Your application owns the session store and any logout propagation to
other SPs. Render the result at the IdP for both success and failure. The local
branch sends no `LogoutResponse` to the initiating SP.

### Start logout at the IdP

Pass the `LogoutSubject` you issued to the SP to `idp.service_provider(&sp).logout(&subject).post()?`. The IdP acts as the session authority and always emits `LogoutRequest@NotOnOrAfter`. The deadline comes from the same issuance lifetime used for assertion time bounds. The five-minute default is library policy. Why that does not claim an ordering against every historical assertion is in [Logout expiration](../explanation/logout-expiration.md).

Both roles verify the sender's signature before accepting a browser logout request or response. Publish the signing certificate in the peer metadata for XML signatures on POST and detached signatures on Redirect or SimpleSign.

## Over SOAP

`StartSlo::soap()` and `RespondSlo::soap()` run the same calls as one back-channel SOAP exchange. Your HTTP client sends the request, and saml-rs reads the reply. The peer that answers publishes `SloEndpoint::soap(...)`. The peer that asks needs no SOAP endpoint of its own to read the reply. saml-rs signs every SOAP logout message it writes, and none carries `RelayState`. `Inbound::soap(body, channel)` reads a received envelope. With `SoapChannel::unattested()`, the message must be signed. When your server or client authenticated the peer with mutual TLS, pass a `SoapChannel` that says so; an unsigned message is then accepted, and a present signature is still checked.

```rust
# use saml_rs::{
#     IdpDescriptor, Inbound, LogoutSubject, SamlError, SamlValidationContext, ServiceProvider, SoapChannel,
#     StartSlo,
# };
# fn post_soap(endpoint: &str, envelope: &str) -> Result<String, SamlError> { unimplemented!() }
# fn log_out(
#     sp: ServiceProvider,
#     idp: IdpDescriptor,
#     subject: LogoutSubject,
#     validation: SamlValidationContext<'_>,
# ) -> Result<(), SamlError> {
let logout = sp.start_slo(&idp, &subject, StartSlo::soap())?;
let request = logout.outbound.soap_request()?;
let reply_body = post_soap(request.endpoint().as_str(), request.envelope())?;
let completed = sp.finish_slo(
    &idp,
    &logout.pending,
    Inbound::soap(reply_body, SoapChannel::unattested()),
    validation,
)?;
# Ok(()) }
```

A responder that cannot process the request answers with HTTP 500 and a SOAP fault. Check the HTTP status before you call `finish_slo`, which reads only a `LogoutResponse`. For HTTP 500, use `SoapBodyElement::from_envelope(envelope)?.fault_code()?` to read the fault code.

The receiving side reads the posted body and returns the response envelope as the HTTP 200 body. A `LogoutResponse` with an error status, including the refusal of an authenticated request with a newer SAML version, a missing or malformed `Version`, no UTC `IssueInstant`, a `NotOnOrAfter` that is not UTC or has passed, not exactly one principal identifier, a `SessionIndex` that is empty or has only XML whitespace, an `EncryptedID` that does not hold one `EncryptedData` followed only by `EncryptedKey` when the receiver has a decryption key, or no `ID` that is an `xs:NCName`, also goes back as HTTP 200. So does the refusal of a request whose signature does not verify, when the `SoapChannel` attests mutual authentication and integrity. Any other error leaves no SAML response to send, whether `receive_slo` or `respond_slo` returned it. Answer it with HTTP 500 and a `SoapFault`. Use the `fault` code of a `SamlError::SoapEnvelope`. For another error, use `SoapFaultCode::Client` only when you know the request must change, such as a missing signature, and `SoapFaultCode::Server` otherwise:

```rust
# use saml_rs::{
#     IdentityProvider, Inbound, LogoutRequest, Received, RespondSlo, SamlError, SamlValidationContext,
#     SoapChannel, SoapFault, SoapFaultCode, SpDescriptor, Status,
# };
# fn logout_status_for(request: &Received<LogoutRequest>) -> Result<Status, SamlError> { unimplemented!() }
# fn answer(idp: IdentityProvider, sp: SpDescriptor, body: String, validation: SamlValidationContext<'_>) {
fn logout_reply(
	idp: &IdentityProvider,
	sp: &SpDescriptor,
	body: String,
	validation: SamlValidationContext<'_>,
) -> Result<String, SamlError> {
	let response = match idp.receive_slo(sp, Inbound::soap(body, SoapChannel::unattested()), validation) {
		Ok(logout_request) => {
			let status = logout_status_for(&logout_request).unwrap_or_else(|_| Status::responder());
			idp.respond_slo(sp, &logout_request, &status, RespondSlo::soap())?
		}
		Err(SamlError::LogoutRequestRefused { refusal, .. }) => {
			idp.respond_slo_refusal(sp, &refusal, RespondSlo::soap())?
		}
		Err(error) => return Err(error),
	};
	Ok(response.soap_response()?.envelope().to_owned())
}

let (http_status, reply_body) = match logout_reply(&idp, &sp, body, validation) {
	Ok(envelope) => (200, envelope),
	Err(error) => {
		let fault = match error {
			SamlError::SoapEnvelope { fault, .. } => fault,
			SamlError::SignatureMissing => SoapFaultCode::Client,
			_ => SoapFaultCode::Server,
		};
		(500, SoapFault::new(fault).envelope().to_owned())
	}
};
# }
```

When `logout_status_for` cannot tell which sessions ended, the example reports `Status::responder()` instead of failing the exchange.

## Next

Follow the [checkout and Rust setup](../tutorial/run-the-sso-example.md),
then run the logout example from the repository root.

```sh
cargo run -p saml-rs --example slo
```

The last line prints the `LogoutResponse` status. The rules for each role are in [Logout](../reference/conformance/single-logout.md).
