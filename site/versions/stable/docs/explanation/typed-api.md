---
title: "Typed API"
description: "Choose a local role and a peer, then select a browser or SOAP binding. Keep explicit control of validation, transport, and application state."
---

A provider represents your application. A descriptor holds a peer's metadata.
The same provider can work with several peers. Select one with
`sp.identity_provider(&idp_descriptor)` or `idp.service_provider(&sp_descriptor)`.
The pair borrows both values. It stores no HTTP connection, session or cache.

## Choose a starting point

| Task | Select a peer first | Use the explicit operations when you need |
| --- | --- | --- |
| [Accept a login](../guides/service-provider-sso.md) | `login` and `finish_login` | A custom recipient URL or clock skew |
| [Issue a response](../guides/identity-provider-sso.md) | `receive_login`, then `respond_login` or `respond_login_refusal` | A shared endpoint with issuer lookup or a custom receiving URL |
| IdP-initiated login | `initiate_login` and `accept_unsolicited_login` | A resolver that selects the IdP from locally trusted metadata |
| [Resolve an artifact](../guides/service-provider-sso.md#resolve-an-http-artifact-response) | `resolve_artifact`, then `finish_login` | An independently supplied validation instant or access to the raw protocol message |
| [Single Logout](../guides/single-logout.md) | `logout`, `receive_logout`, `respond_logout` and `finish_logout` | Asynchronous logout or a separately stored SP logout subject |
| [Change an identifier](../guides/name-id-management.md) | `change_sp_provided_id`, `change_name_id` or `terminate_name_id` | The inbound request, refusal or completion operations |

The binding determines the last call. For example, `login().redirect()`
sends an authentication request by HTTP-Redirect. The response can still
arrive by HTTP-POST. You can pass its pending request to `finish_sso` if
your callback needs a custom `SamlValidationContext`.

## Choose what to configure once

Use `ServiceProvider::builder` with `acs_post` for an HTTP-POST assertion
consumer. Use `IdentityProvider::builder` with `sso_post` or `sso_redirect`
for login endpoints. Both accept credentials and a `slo_redirect` URL.

For more bindings or [validation policies](../guides/validation-preset.md),
call `.into_config_builder()?` after setting the required endpoints. It
keeps your credentials and URLs. Finish with `.build()?` and pass the
configuration to `ServiceProvider::new` or `IdentityProvider::new`. To start
with a different binding, use `SpConfig::builder` or `IdpConfig::builder`.

For a signed entity descriptor, pass the expected ID and independent
signing certificates to `from_signed_metadata`. For a federation, import
the aggregate with `MetadataAggregate::from_xml` and select the role by
entity ID. To inspect the selected role's certificates, call
`x509_certificates` on its descriptor. Certificates listed by the peer
do not establish trust in the metadata publisher.

## Keep application state between requests

Save pending requests with the browser session. Pass all received form
fields, including duplicates, or the original Redirect query. Use the
provider clock for login and keep a shared replay cache. Logout takes
an explicit validation context because the application chooses the
receiving URL, replay retention and expiry policy. Use
`SamlValidationContext::with_cache(now, cache)` to supply the validation
instant and require a replay cache.

The application authenticates users, sends HTTP messages and describes
the actual protections of a SOAP channel. Select a binding-specific
accessor such as `redirect_url()` for a route with one binding. An adapter
that handles several bindings can match on `outbound.delivery()`.

[Coverage](../reference/coverage.md) lists the supported exchanges by role
and binding.
