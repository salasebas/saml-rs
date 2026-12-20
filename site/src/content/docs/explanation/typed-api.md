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
| [Issue a response](../guides/identity-provider-sso.md) | `receive_login`, then `respond_login` or `respond_login_refusal` | A custom replay retention period |
| IdP-initiated login | `initiate_login` and `accept_unsolicited_login` | An independently supplied validation instant |
| [Resolve an artifact](../guides/service-provider-sso.md#resolve-an-http-artifact-response) | `resolve_artifact`, then `finish_login` | An independently supplied validation instant or access to the raw protocol message |
| [Single Logout](../guides/single-logout.md) | `logout`, `receive_logout`, `respond_logout` and `finish_logout` | Asynchronous logout or a separately stored SP logout subject |
| [Change an identifier](../guides/name-id-management.md) | `change_sp_provided_id`, `change_name_id` or `terminate_name_id` | The inbound request, refusal or completion operations |
| [Map an identifier](../reference/conformance/name-id-mapping.md) | `start_name_id_mapping` on the selected IdP and `answer_name_id_mapping` on the authenticated requester | To supply both SP descriptors in one call |

At a shared URL, use `idp.receive_login(max_age).resolve_with(lookup)` for
[requests](../guides/identity-provider-sso.md#share-a-login-url-across-service-providers)
or `sp.accept_unsolicited_login().resolve_with(lookup)` for
[unsolicited POST responses](../guides/service-provider-sso.md#accept-an-idp-initiated-login).
The lookup selects a trusted descriptor by the unauthenticated issuer.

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

For [Enhanced Client/Proxy login](../reference/coverage.md#enhanced-clientproxy-login),
call `.into_config_builder()?` on each builder. Append the SP's PAOS
consumer with `paos_acs` and the IdP's SOAP endpoint with `soap_sso`.
The PAOS operations take SOAP envelopes directly. Browser binding
iterators omit these endpoints.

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

## Select signing algorithms for login

With a crypto provider, call `peer.signing_for_role(index, signatures, digests)?`
on a trusted peer. Use the zero-based index in the descriptor's `roles()`.
The lists allow RSA SHA-2 signatures and SHA-2 reference digests. The peer's
preferences determine the order when present. An external signer supports
only RSA-SHA256. The SP's signing policy still decides whether to sign.

Use the result for `login` on the SP or for `respond_login`,
`respond_login_refusal` and `initiate_login` on the IdP. The binding still
determines the endpoint. An endpoint in another role causes an error.
Use the original peer to receive requests and finish login. Select again
when you replace the descriptor.

For other exchanges, `with_peer_signing` on a configuration applies the
selection to the entire provider. Dedicate that provider to one peer and role.

## Load signing credentials and plan rotation

Wrap each PEM value where you read it. The types keep the certificate and
key in the right positions at the call to `Credentials::signing`. The key
wrapper takes ownership of the file contents. With a crypto provider, the
configuration builder checks that the key matches the certificate.

```rust
use saml_rs::{CertificatePem, Credentials, PrivateKeyPem};
use std::{fs, io, path::Path};

fn load_signing(dir: &Path) -> io::Result<Credentials> {
    let cert = CertificatePem::new(fs::read_to_string(dir.join("cert.pem"))?);
    let key = PrivateKeyPem::new(fs::read_to_string(dir.join("key.pem"))?);
    Ok(Credentials::signing(cert, key))
}
```

For an encrypted key with `crypto-rustcrypto`, use
`X509Credential::with_passphrase` and
`Credentials::with_signing_credential`.

During rotation, `credentials.signing_certificates().map(CertificatePem::not_after)`
yields one expiration per certificate in metadata order, including duplicates.
An unknown expiration yields `None`.

Use `credentials.signing_certificate()` to identify the active PEM or external
signer's certificate. It comes first when present. Without a signer, the
iterator still yields all entries in `additional_signing_certificates()`.

## Import signed metadata

Obtain the publisher's signing certificates independently of the XML.
Pass them as `pins` when you import the document.

- For an IdP, SP, or attribute authority, call `from_signed_metadata(id, xml, pins)`
  on `IdpDescriptor`, `SpDescriptor`, or `AttributeAuthority`. Supply the entity ID you expect.
- For custom XML limits or schema validation on an IdP or SP descriptor,
  call `from_signed_metadata_with_xml_policy(id, xml, pins, &policy)`.
- For a federation, call `MetadataAggregate::from_signed_metadata(xml, pins, limits)`.
  Pin only keys authorized to sign the entire federation. Check `excluded_entity_ids()`
  for members whose signatures failed. Select a peer by entity ID.

To inspect the selected role's certificates, call
`x509_certificates` on its descriptor. Certificates listed by the peer
do not establish trust in the metadata publisher.

Use `idp.ui_info()?` for UI information alone. To pair each role's display
names with its contacts, read both fields from the same role.
The same loop works with `sp.roles()` on a trusted `SpDescriptor`.

```rust
# use saml_rs::{IdpDescriptor, SamlError};
# fn inspect(idp: &IdpDescriptor) -> Result<(), SamlError> {
let mut directory = Vec::new();
for role in idp.roles() {
	let names = role.ui_info()?.display_names;
	let contacts = role.description()?.contacts;
	directory.push((names, contacts));
}
# Ok(()) }
```

Use the directory only after the loop succeeds. A later role can contain
malformed data even if the first role has a usable name. Empty roles keep
their place in document order.

For an IdP, check the destination of `role.error_url()` before displaying
a support link. Use `role.advertised_attributes()?.by_name("role")` to
inspect that role's declarations. They describe capabilities. Read the
user's actual attributes from the verified session.

## Inspect published endpoints

`SsoRequestBinding::iter()`, `SsoResponseBinding::iter()` and
`LogoutBinding::iter()` list the bindings the library supports for each
operation. Check local endpoints and peer metadata separately.

Use `idp.single_sign_on_locations(binding)` to list login URLs. On either
descriptor, `single_logout_services(binding)` keeps each request URL with
its optional response URL. Call `effective_response_location()` on a service
to fall back to its own request URL.

Both iterators preserve document order and repeated entries. An invalid
URL produces an error for that entry. The singular methods still read only
the first matching location.

Browser delivery prefers HTTPS and can choose a later URL. Use
`require_https` to refuse HTTP fallback. SOAP replies use the original
HTTP exchange. The `compare_metadata` example shows the published URLs
so you can spot changes before a rotation.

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
