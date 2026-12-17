---
title: "Typed API"
description: "How providers, peer descriptors, and bindings fit together, and what your application stores between requests."
---

A provider represents your application as a service provider (SP) or
identity provider (IdP). A descriptor holds a peer's metadata.
You can reuse one provider with several peers. Select a peer with
`sp.identity_provider(&idp_descriptor)` or `idp.service_provider(&sp_descriptor)`.
The pair borrows both values. Your application manages HTTP connections,
sessions, and caches.

## Choose a starting point

| Task | Select a peer first | Use the explicit operations when you need |
| --- | --- | --- |
| [Accept a login](../guides/service-provider-sso.md) | `login` and `finish_login` | An independently supplied validation instant |
| [Issue a response](../guides/identity-provider-sso.md) | `receive_login`, then `respond_login` or `respond_login_refusal` | A shared endpoint with issuer lookup or a custom replay retention period |
| IdP-initiated login | `initiate_login` and `accept_unsolicited_login` | A resolver that selects the IdP from locally trusted metadata |
| [Resolve an artifact](../guides/service-provider-sso.md#resolve-an-http-artifact-response) | `resolve_artifact`, then `finish_login` | An independently supplied validation instant or access to the raw protocol message |
| [Single Logout](../guides/single-logout.md) | `logout`, `receive_logout`, `respond_logout` and `finish_logout` | Asynchronous logout or a separately stored SP logout subject |
| [Change an identifier](../guides/name-id-management.md) | `change_sp_provided_id`, `change_name_id` or `terminate_name_id` | The inbound request, refusal or completion operations |

The last call selects the binding. For example, `login().redirect()`
prepares an HTTP-Redirect request. Your application redirects the browser.
The response can still arrive by HTTP-POST. If you already have an `Inbound`,
pass it to `.inbound(input, cache)` on either side of the login.
If your callback needs a custom
`SamlValidationContext`, pass the pending request to `finish_sso`.

## Choose what to configure once

Use `ServiceProvider::builder` with `acs_post` for an HTTP-POST assertion
consumer. Use `IdentityProvider::builder` with `sso_post` or `sso_redirect`
for login endpoints. Both accept credentials and a `slo_redirect` URL.

For other bindings, pass a typed endpoint to `acs_endpoint`, `sso_endpoint`
or `slo_endpoint`. Each call appends an endpoint. Repeating `acs_post` or
`slo_redirect` replaces only the URL set by the previous call to that method.
The remaining endpoints keep their call order.

Both builders accept [validation policies](../guides/validation-preset.md)
and XML settings. Use `contact` and `organization` for the entity, and
`role_description` for the SSO role. The SP also accepts a
`discovery_service` and one or more `attribute_consuming_service` entries.

Use `.build()?` for a provider or `.build_config()?` for a validated
`SpConfig` or `IdpConfig`. To set algorithm preferences or the IdP issuance
lifetime, call `.into_config_builder()?` after adding the required endpoints.
It keeps your settings and returns the same type of builder as
`SpConfig::builder` or `IdpConfig::builder`.

For a signed entity descriptor, pass the expected ID and independent
signing certificates to `from_signed_metadata`. For a federation, import
the aggregate with `MetadataAggregate::from_xml` and select the role by
entity ID. To inspect the selected role's certificates, call
`x509_certificates` on its descriptor. Certificates listed by the peer
do not establish trust in the metadata publisher.

## Keep application state between requests

Save pending requests with the browser session. For HTTP-POST, pass all
form fields, including duplicates. For HTTP-Redirect, pass the original
query string.

`finish_login` uses the provider's clock and the replay cache you supply.
Share the cache across instances. Logout takes an explicit validation
context because your application chooses the receiving URL, replay retention,
and expiry policy. Use `sp.validation_with_cache(cache)` or
`idp.validation_with_cache(cache)` to read the provider's clock when you
create the context. To supply the time yourself, use
`SamlValidationContext::with_cache(now, cache)`.

The application authenticates users, sends HTTP messages and describes
the actual protections of a SOAP channel. Select a binding-specific
accessor such as `redirect_url()` for a route with one binding. An adapter
that handles several bindings can match on `outbound.delivery()`.

[Coverage](../reference/coverage.md) lists the supported exchanges by role
and binding.
