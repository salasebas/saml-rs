# Single Logout

Run `cargo run -p saml-rs --example slo` to see the [POST exchange](../../examples/slo.rs).
The last line shows the logout status. Your application stores sessions
and coordinates logout across providers.

## Configure browser endpoints

Publish each provider's signing certificate and HTTPS `SingleLogoutService`.
Pass `SloEndpoint::post(url)?` or `SloEndpoint::redirect(url)?` to
`slo_endpoint` on each builder. To separate responses from requests,
add `.with_response_location(reply_url)?` to the endpoint.

At `Location`, call `peer.receive_logout(validation).inbound(input)?`.
At `ResponseLocation` or the shared URL, call
`peer.finish_logout(&pending, validation).inbound(input)?`.
Use the validation context for the receiving endpoint. Pass the raw query
for Redirect or all form fields for POST and SimpleSign.

## Start at the SP

If `session.is_one_time_use()` is true, use the assertion immediately.
Keep none of its contents for later logout. Otherwise store `session.issuer()`
alongside `session.logout_subject()`. Keep the full `NameID` and every
session index. A stored subject carries no issuer.

1. Select each issuing IdP with `sp.identity_provider(idp)`. Call
   `peer.logout(&session).require_https().post()?` or
   `peer.logout_subject(&subject).require_https().redirect()?`.
   Both require a session index. Without `require_https()`, the SP allows
   HTTP when no HTTPS endpoint matches the binding.
2. Save `logout.pending.into_snapshot()` on the server, bound to the browser
   and accessible after sign-out. Authenticate any browser-carried snapshot.
   End the local session before sending `logout.outbound.redirect_url()?`
   or `logout.outbound.post_form()?.to_html_document()` with `logout.outbound.headers()`.
3. Restore the pending request with `PendingLogoutRequest::from_snapshot`.
   Use `input.unverified_relay_state()?` only for lookup. Verify the same
   input with `finish_logout`. Consume the pending request once. For reuse,
   set `with_replay_retention` on a validation context with a replay cache
   for the entire reuse window. Successful responses have no expiry.
4. Check `completed.status().subordinate()` for `PartialLogout` even on
   success. For `SamlError::StatusNotSuccess`, inspect `error.status()`.

If an [entity identifier](name-id-management.md) is invalid, preserve it
for incoming matches. End the local session and arrange IdP logout separately.

## Receive at the SP

After verification, invalidate every session for which
`received.matches_sp_session(&stored_issuer, &stored_subject)` returns true.
Without an index, the request covers all sessions for that issuer and
`NameID`. Otherwise at least one index must match. A `BaseID` or an
undecryptable identifier matches none. Report the outcome with `respond_logout`.

On both roles, return the same status for a missing `NameID` and an unmatched
one. Different answers can disclose whether ciphertext is well formed.
If all peers use AES-GCM, set `XmlEncryptionPolicy::cbc_decryption` to
`CbcDecryptionPolicy::Reject`.

To reject late logins, build `OutstandingLogout` records from the verified
issuer, full `NameID`, indexes, and `NotOnOrAfter` of each request. Pass all
records for the IdP to `.outstanding_logouts(&records)` after
`finish_login(&pending)` or `accept_unsolicited_login()`. An unexpired match
rejects the login and records the assertion ID in the replay cache.

## Coordinate logout at the IdP

1. Match the verified requester, full identifier, and session indexes.
   Keep the verified `Received<LogoutRequest>` on the server during browser
   visits. If you reconstruct it, validate at the original receipt time.
2. Contact any upstream authority, then each other participant. Skip the
   requester. Use `idp.service_provider(sp).logout(&subject).post()?` with
   the subject issued to that SP, then `finish_logout`. Continue after
   failures. IdP requests expire after the assertion lifetime, five minutes
   by default.
3. End matching local sessions. Pass `Status::success()` for local success
   or an error such as `Status::responder()` to `respond_logout`.
   Add `SubordinateStatusCode::partial_logout()` with `with_subordinate`
   if any participant failed to confirm. See the
   [IdP duties](../conformance/single-logout.md#identity-provider).

## Let the IdP show the result

For browser logout, use the same binding and HTTPS policy to check support
and send the request. Fall back to ordinary logout for absent or negative
support.

```rust
use saml_rs::{
	IdpDescriptor, LogoutRequest, LogoutSubject, Outbound, PendingLogoutRequestSnapshot,
	SamlError, ServiceProvider, StartSlo,
};

fn start_logout(
	sp: &ServiceProvider,
	idp: &IdpDescriptor,
	subject: &LogoutSubject,
) -> Result<(Outbound<LogoutRequest>, Option<PendingLogoutRequestSnapshot>), SamlError> {
	let options = StartSlo::redirect().require_https();
	if sp.async_slo_support(idp, &options)? == Some(true) {
		return Ok((sp.start_async_slo(idp, subject, options)?, None));
	}
	let logout = sp.start_slo(idp, subject, options)?;
	Ok((logout.outbound, Some(logout.pending.into_snapshot())))
}
```

At the IdP, use `receive_logout_with_async(validation).inbound(input)`.
For `IdpLogoutAction::CompleteLocally`, propagate logout and show the
outcome at the IdP, even on failure. Send no response to the SP.
For `Respond`, follow the ordinary flow. For `SamlError::LogoutRequestRefused`,
use `respond_logout_refusal`.

## Exchange SOAP messages

Only the responder publishes `SloEndpoint::soap`. Use `StartSlo::soap()`
and send `logout.outbound.soap_request()?` with your HTTP client. SOAP
carries no `RelayState`. Propagate incoming SOAP logout over SOAP.

saml-rs signs outgoing messages. Use `SoapChannel::unattested()` to require
incoming signatures. Attest mutual authentication and integrity only if the
transport provides both. This permits unsigned messages while still
checking any signature present.

Return HTTP 200 for every `LogoutResponse`, including errors built with
`respond_slo_refusal`. If no response is possible, return HTTP 500 with
a `SoapFault`. Preserve the fault from `SamlError::SoapEnvelope`. Otherwise
choose `SoapFaultCode::Client` only when the request must change and
`SoapFaultCode::Server` for other failures.

On HTTP 500, read `SoapBodyElement::from_envelope(envelope)?.fault_code()?`.
Pass only a `LogoutResponse` envelope to `finish_slo` with `Inbound::soap`.
