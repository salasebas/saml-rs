# Move an ECP endpoint from the old PAOS API

This guide covers applications that kept Enhanced Client/Proxy login on
0.8 when [0.9 removed it](../0.8.x-to-0.9.0/compile-errors.md#remove-ecp-and-paos).
Finish or expire pending logins before switching handlers. Start new requests
instead of reusing old `PendingPaosSsoSnapshot` data.

## Configure the providers

1. Publish a PAOS assertion consumer service with `paos_acs(url, index)` on
   the SP builder. Use an index distinct from your browser endpoints.
2. Publish the IdP's SOAP login endpoint with `soap_sso(url)` on the IdP
   builder. Exchange trusted metadata before you switch traffic.
3. Use the public endpoint URLs from your routing configuration. Select the
   peer from trusted configuration before processing either envelope.
   Share replay storage across replicas. At a shared consumer, pass the
   receiving URL to `SamlValidationContext::with_recipient_endpoint`.

## Update the SP

Configure a signing key for PAOS even if you use `DoNotSign` for browser
login. To send an unsigned request, call `allow_unsigned_authn_request()`.
The SP still needs a key if its metadata sets `AuthnRequestsSigned` or
the IdP sets `WantAuthnRequestsSigned` to true.

1. Replace `PaosClientRequest` with `check_paos_client_headers(accept, paos)?`
   on the incoming HTTP headers.
2. Replace `StartPaosSso::to_soap_endpoint` with
   `StartPaosSso::new(soap_endpoint)` using an `EndpointUrl`.
   Use `passive` for `is_passive` and pass a `RelayState` to `relay_state`.
   Remove `?` after `provider_name` and `acs_url`. Pass an `EndpointUrl`
   to `acs_url`.
3. Select `let peer = sp.identity_provider(&idp_descriptor);`.
   Replace `start_paos_sso` with `peer.start_paos_login(options)?`.
   Save `started.pending` for that client and return the status, headers,
   and envelope from `started.http_response`.
4. Pass the returned envelope directly, without `PaosSsoResponse`, to
   `peer.finish_paos_login(&pending, envelope, validation)?`.
   If you used `finish_paos_sso_with_outstanding_logout`, call
   `finish_paos_login_with_outstanding_logouts` with a slice of
   `OutstandingLogout` values as the last argument.

## Update the IdP

Build `validation` with a replay cache. Set `with_authn_request_age` to
a bounded age and `with_replay_retention` to a duration longer than that
age plus both clock skew tolerances. For example, with a five-minute age
limit and the default five minutes of skew in each direction, retain
request IDs for sixteen minutes. Without retention, storing an accepted
signed request fails.

1. Select `let peer = idp.service_provider(&sp_descriptor);`.
   Replace `PaosAuthnRequest` and `receive_paos_sso` with
   `peer.receive_paos_login(envelope, &soap_endpoint, validation)`.
   For `SamlError::PaosRequestRefused { refusal, .. }`, return the
   response from `peer.respond_paos_login_refusal(&refusal)?`.
2. Inspect `request.authentication()` and `request.message()` on the
   returned `PaosRequest`. Authenticate the user under the request's
   constraints before issuing an assertion.
3. Replace `respond_paos_sso` and `reject_paos_sso` with
   `peer.respond_paos_login(&request, outcome)?`. Move the subject,
   authentication instant, context, and attributes into `SsoAssertion`.
   For a denial, pass `SsoOutcome::request_denied()`.

For a SOAP envelope error, replace `paos_soap_fault` with
`SoapFault::new(fault)` using the code from `SamlError::SoapEnvelope`.
Return HTTP 500 with the fault headers and envelope.

Run `cargo run -p saml-rs --example paos` to try the
[exchange](../../../examples/paos.rs). Your application still supplies the
transport and a separate [enhanced client](../../conformance/ecp.md).
