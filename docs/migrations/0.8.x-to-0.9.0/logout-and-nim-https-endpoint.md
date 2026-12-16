# Send logout and name identifier management messages to a published https endpoint

This change affects a service provider or an identity provider that sends
Single Logout or name identifier management messages through the browser, and
any caller of `allow_http_single_logout` or `allow_http_name_id_management`.

## Messages go to the first `https` endpoint, or to the first one

These calls now send a message to the peer's first endpoint for the binding
whose URL is `https`. When no endpoint for the binding is `https`, they send it
to the first one, even an `http` one:

- `start_slo`, `respond_slo`, and `respond_slo_refusal` on both roles, on
  HTTP-Redirect, HTTP-POST, and HTTP-POST-SimpleSign.
- `ServiceProvider::start_async_slo` on HTTP-Redirect, HTTP-POST, and
  HTTP-POST-SimpleSign.
- `start_name_id_management_redirect` and
  `respond_name_id_management_redirect` on both roles.
- `receive_name_id_management_redirect` on both roles, for the response to a
  refused request.

A request uses `Location`. A response uses `ResponseLocation`, or `Location`
when the endpoint has none. The `Destination` of the message names the same
URL. SOAP requests from either role still use the first endpoint for the
binding. A SOAP response still returns on the request's exchange.

In 0.8, these calls took the first endpoint for the binding. The service
provider's logout calls and both roles' name identifier management calls
returned `SamlError::ProtocolProfile` when that endpoint was `http`, unless the
caller selected `allow_http_single_logout` or `allow_http_name_id_management`.
The identity provider's logout calls used the first endpoint whatever its
scheme.

SAML Profiles §4.4.3 and §4.5.3 recommend TLS for these HTTP exchanges, as
§4.1.3.3 does for the `AuthnRequest`. The calls now choose an endpoint the way
[`start_sso` does](sso-https-endpoint.md).

## Remove the `allow_http` calls

`allow_http_single_logout` on `StartSlo` and `RespondSlo`, and
`allow_http_name_id_management` on `StartNameIdManagement`,
`ReceiveNameIdManagement`, and `RespondNameIdManagement`, are removed. A call
fails to compile.

To upgrade, delete the call. A peer that publishes only `http` endpoints for
the binding now receives the message without it. No option sends a message to
an earlier `http` endpoint when the peer publishes an `https` one for the
binding.

If you call `ServiceProvider::start_async_slo` and the identity provider lists
an `http` endpoint before an `https` one, confirm that the `https` endpoint
supports asynchronous logout.

## Refuse `http` endpoints with `require_https`

To keep the 0.8 refusal, call `require_https()` on the options. The call then
returns `SamlError::ProtocolProfile` when no endpoint for the binding is
`https`, or `SamlError::Invalid` when the first endpoint is not a URL.

For SOAP logout, `require_https()` has no effect. SOAP name identifier
management [takes the encryption policy directly](typed-operations.md#pass-the-encryption-policy-directly-over-soap).
Enforce HTTPS in your SOAP client for both exchanges.

```rust
use saml_rs::{IdpDescriptor, LogoutSubject, ServiceProvider, StartSlo};

fn run(
    sp: ServiceProvider,
    idp: IdpDescriptor,
    subject: LogoutSubject,
) -> Result<(), saml_rs::SamlError> {
    let started = sp.start_slo(&idp, &subject, StartSlo::redirect().require_https())?;
    Ok(())
}
```
