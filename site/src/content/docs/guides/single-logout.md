---
title: "Single Logout"
description: "Start or receive Single Logout as a service provider or identity provider over a browser binding or SOAP."
---

Select the peer with `sp.identity_provider(&idp)` or `idp.service_provider(&sp)`.
Your application stores sessions and coordinates logout across peers.

For browser logout, publish a `SingleLogoutService` and a signing certificate
in each provider's metadata. Both roles verify XML signatures on HTTP-POST
and detached signatures on HTTP-Redirect and HTTP-POST-SimpleSign.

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

On either role, pass an existing `Inbound` to `.inbound(input)` on
`receive_logout` or `finish_logout`. Use the validation context for the
endpoint that received the message.

## Service provider

Start with the `SsoSession` from sign-in. For HTTP-POST, pass `SloEndpoint::post`
to `SpConfigBuilder::slo_endpoint`. For HTTP-Redirect, use `ServiceProvider::builder(entity_id).slo_redirect(url)`.

1. Select the IdP that issued the assertion. The SP checks the issuer and requires a logout subject with at least one session index.
2. Save `logout.pending` with the browser session. Send the signed request in `logout.outbound` to the browser.
3. When the response arrives, restore the pending request. Call `finish_logout` with the binding that delivered the response.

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
store_with_session(logout.pending.into_snapshot());

let pending = PendingLogoutRequest::from_snapshot(load_snapshot())?;
let completed = provider.finish_logout(&pending, validation).post(response_fields)?;
let status = completed.status();
# Ok(()) }
```

For HTTP-Redirect, start with `.redirect()?` and pass the raw response query to `.redirect(query)?`.

Check `status.subordinate()` for `PartialLogout`. The IdP can end its own
session even when another participant does not confirm logout.
If a verified, correlated response reports a failure, you get
`SamlError::StatusNotSuccess`. Use `error.status()` to read the top-level
code and any subordinate code.

The SP prefers the IdP's first HTTPS logout endpoint for the binding.
If none uses HTTPS, it selects the first endpoint for that binding.
To reject HTTP, use `provider.logout(&session).require_https().post()?`.
To specify a reason, call `.reason(uri)` before choosing the binding.

### Start with a stored subject

Run [the logout example](https://github.com/salasebas/saml-rs/blob/main/examples/slo.rs)
with `cargo run -p saml-rs --example slo`. The SP counts the session indexes.
The IdP checks the full identifier and the index it issued before it reports success.

Before you store a subject, check `session.is_one_time_use()`. If it returns
`true`, [use the assertion immediately](../reference/conformance/metadata-and-replay.md#onetimeuse-application-duties)
and keep none of its contents for later logout.

A `LogoutSubject` has no issuer. For reusable assertions, store `session.issuer()` alongside
`session.logout_subject()`. Keep the full `NameID` and all session indexes.
Select the IdP by that stored issuer before you call `logout_subject` or
`async_logout`. Both require at least one session index.

For `entity`, the SP requires an absolute URI of at most 1024 characters
with collapsed whitespace and no qualifiers. If the IdP issued an invalid
identifier, keep it intact for incoming logout requests. End the local
session and arrange logout at the IdP separately.

```rust
# use saml_rs::{IdentityProviderPeer, LogoutSubject, RelayState, SamlError};
# fn start(provider: IdentityProviderPeer<'_>, subject: LogoutSubject, state: RelayState) -> Result<(), SamlError> {
let logout = provider.logout_subject(&subject).relay_state(state).redirect()?;
# Ok(()) }
```

### Store the pending request

Consume each live pending logout once. If you allow reuse, supply a replay
cache and set `with_replay_retention` to cover the full reuse window.
A successful logout response has no expiry for the cache to use.

Keep the snapshot on the server or authenticate it if the browser carries it.
The SP trusts it to identify the request. The `serde` feature supports
[JSON snapshots](../reference/features.md#serialize-pending-snapshots-with-serde).

If you index requests by `RelayState`, keep the original input for verification.

1. Build `let input = Inbound::post(response_fields);` or use `Inbound::redirect(query)` with the raw query.
2. Use `input.unverified_relay_state()?` only to look up the pending request.
3. Call `provider.finish_logout(&pending, validation).inbound(input)?` to verify the same input and match it to the request.

### Let the IdP present the result

With [asynchronous logout](https://docs.oasis-open.org/security/saml/Post2.0/saml-async-slo/v1.0/saml-async-slo-v1.0.html),
the IdP shows the result to the user. Choose the binding and HTTPS policy once.
Borrow the same `StartSlo` to check the request endpoint and then pass it
to the method that starts logout.

- `Some(true)` means the endpoint advertises asynchronous logout.
- `Some(false)` means the endpoint explicitly declines it.
- `None` means the endpoint omits the attribute.

Use ordinary logout unless the endpoint advertises support.

```rust
# use saml_rs::{IdpDescriptor, LogoutSubject, PendingLogoutRequestSnapshot, SamlError, ServiceProvider, StartSlo};
# fn store_with_session(snapshot: PendingLogoutRequestSnapshot) {}
# fn log_out(sp: ServiceProvider, idp: IdpDescriptor, subject: LogoutSubject) -> Result<(), SamlError> {
let options = StartSlo::redirect().require_https();
let support = sp.async_slo_support(&idp, &options)?;
let outbound = if support == Some(true) {
	sp.start_async_slo(&idp, &subject, options)?
} else {
	let logout = sp.start_slo(&idp, &subject, options)?;
	store_with_session(logout.pending.into_snapshot());
	logout.outbound
};
let url = outbound.redirect_url()?;
# Ok(()) }
```

End the local session before you redirect the browser to `url`. For ordinary
logout, keep the pending snapshot accessible after sign-out so you can call
`finish_logout` on return. Asynchronous logout sends no response to the SP.

For `StartSlo::post()` or `StartSlo::simple_sign()`, send
`outbound.post_form()?.to_html_document()` instead of a redirect.
Include `outbound.headers()` in either HTTP response.

### Receive a logout from the IdP

For [reusable assertions](#start-with-a-stored-subject), store `session.issuer()` and the value from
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

Without a `SessionIndex`, the request matches all sessions with the same issuer and `NameID`.
Otherwise, at least one index must match. A `BaseID` or an undecryptable identifier matches no session.
After checking all candidates, report the outcome with `respond_logout`.

On both roles, return the same status for a missing `NameID` and one that matches no session.
The signer may have received the `EncryptedID` from someone else.
Different answers could reveal whether the encrypted text is well-formed.
If every peer uses AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to
`CbcDecryptionPolicy::Reject` to reject CBC before decryption.

### Check sign-ins that arrive after logout

Use `OutstandingLogout` during SSO to check an assertion that arrives after a
logout request. Build the record from the issuer, full `NameID`, session
indexes, and `NotOnOrAfter` of the same authenticated request. After
`finish_login(&pending)` or `accept_unsolicited_login()`, call
`.outstanding_logouts(&records)` with all records for the IdP. An unexpired
match rejects the sign-in and records the assertion ID in the replay cache.
For a custom validation context, use `finish_sso_with_outstanding_logout`
or `accept_unsolicited_sso_with_outstanding_logout`.

## Identity provider

1. Pass all posted `LogoutRequest` fields to `receive_logout(validation).post(request_fields)`.
2. Find the affected sessions and participants by authenticated requester, principal identifier, and session indexes.
   Keep each SP's full `NameID`, including its qualifiers, alongside the session indexes.
3. Skip the initiating SP. Call `logout` and `finish_logout` for each other participant over a supported binding.
   Continue if one exchange fails. For an incoming SOAP request, use a synchronous binding that needs no browser.
4. End the matching local sessions. Report the outcome to the initiating SP with `respond_logout`.

In the example, your `logout_status_for` function handles steps 2 and 3 and ends the local sessions.
Use `Status::success()` if local logout succeeds or an error such as `Status::responder()` if it fails.
If any other participant was unreachable or failed to confirm logout,
add `SubordinateStatusCode::partial_logout()` with `Status::with_subordinate`.
See [the IdP's logout duties](../reference/conformance/single-logout.md#session-authority-application-duties).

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

The IdP can respond over any browser binding the SP publishes.
The response preserves the request's `RelayState`.

When the browser visits other participants, keep the `Received<LogoutRequest>`
until you can call `respond_logout`. Use the same [server-side storage options as for login](identity-provider-sso.md#keep-the-request-while-the-user-signs-in).
If you reconstruct the request with `receive_logout`, use the original validation time for the `NotOnOrAfter` check.

### Receive asynchronous logout

Use `receive_logout_with_async` on an IdP endpoint that supports
asynchronous logout over HTTP-Redirect, HTTP-POST, or HTTP-POST-SimpleSign.
The method verifies the request before it looks for the extension. If you
already have an `Inbound`, pass it to `.inbound(input)`. SOAP requests
always require an ordinary response.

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
use saml_rs::{IdpLogoutAction, SamlError};

let app = idp.service_provider(&sp);
match app.receive_logout_with_async(validation).post(request_fields) {
    Ok(IdpLogoutAction::CompleteLocally(request)) => {
        let outcome = end_sessions(request.issuer(), request.name_id(), request.session_indexes());
        render_logout_result(outcome)
    }
    Ok(IdpLogoutAction::Respond(request)) => {
        let status = logout_status_for(&request)?;
        send_post(app.respond_logout(&request, &status).post()?)
    }
    Err(SamlError::LogoutRequestRefused { refusal, .. }) => {
        send_post(app.respond_logout_refusal(&refusal).post()?)
    }
    Err(error) => render_logout_failure(error),
}
# }
```

For `CompleteLocally`, select sessions by requesting SP, full `NameID`, and session indexes.
Propagate logout to other participants and end the matching sessions.
Show success or failure at the IdP. Send no `LogoutResponse` to the initiating SP.

### Start logout at the IdP

Pass the `LogoutSubject` you issued to the SP to `idp.service_provider(&sp).logout(&subject).post()?`.
The IdP sets `LogoutRequest@NotOnOrAfter` using the assertion lifetime, five minutes by default.
See [Logout expiration](../explanation/logout-expiration.md).

## Over SOAP

Only the responder needs to publish `SloEndpoint::soap(...)`.
Send the envelope with your HTTP client. SOAP carries no `RelayState`.

saml-rs signs every SOAP logout message it sends. Use `SoapChannel::unattested()`
to require a signature on incoming messages. Only attest mutual authentication
and integrity if your transport provides both, for example through mutual TLS.
With that attestation, saml-rs accepts unsigned messages and checks any signature present.

### Send the request

Check the HTTP status in `post_soap` before calling `finish_slo`.
For HTTP 500, read the fault with `SoapBodyElement::from_envelope(envelope)?.fault_code()?`.
Pass only a `LogoutResponse` envelope to `finish_slo`.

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

### Answer the request

Return HTTP 200 whenever you have a `LogoutResponse`, including a SAML error status.
For `SamlError::LogoutRequestRefused`, build that response with `respond_slo_refusal`.
A refusal can include a failed signature check if the channel attests mutual authentication and integrity.

If you cannot produce a SAML response, return HTTP 500 with a `SoapFault`.
Use the `fault` from `SamlError::SoapEnvelope` when available.
Otherwise, choose `SoapFaultCode::Client` only if the request must change,
such as when a required signature is missing. Use `SoapFaultCode::Server` for other errors.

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
