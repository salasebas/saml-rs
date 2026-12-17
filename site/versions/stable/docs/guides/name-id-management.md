---
title: "Name identifier management"
description: "Change the NameID issued by an IdP, update the SPProvidedID supplied by an SP, or end the identifier relationship."
---

The SP can change its `SPProvidedID`. The IdP can replace the `NameID` value.
Either provider can end the relationship. Transient identifiers support none of these operations.

Use the current `NameId`, including its format, qualifiers, and latest `SPProvidedID`.
For HTTP-Redirect, configure signing credentials on both providers.
Publish each provider's HTTPS endpoint in metadata.

- On the SP, use `SpConfigBuilder::manage_name_id_redirect_service`.
- On the IdP, pass `ManageNameIdService::redirect` to `IdpConfigBuilder::manage_name_id_service`.

For each redirect request, save `snapshot` and the proposed change in the
server-side session. Then redirect the browser to `location`.

## Change the SP's identifier

Ask the IdP to include a new `SPProvidedID` the next time it issues the same `NameID`.

```rust
# use saml_rs::{IdpDescriptor, NameId, SamlError, ServiceProvider};
# fn start(sp: &ServiceProvider, idp: &IdpDescriptor, current: &NameId) -> Result<(), SamlError> {
let started = sp.identity_provider(idp)
	.change_sp_provided_id(current, "alias-42")
	.redirect()?;
let snapshot = started.pending.snapshot();
let location = started.outbound.redirect_url()?;
# Ok(()) }
```

By default, `redirect()` signs the request and leaves both identifiers in
plaintext. To encrypt them, publish an encryption certificate for the receiving
role and use `redirect_with` as in the next example.

## Change the IdP's identifier

Keep the original format and qualifiers. If the original `NameID` had no `Format`,
use `current.clone().with_format(NameIdFormat::Unspecified)` for changes and termination.
Otherwise, the IdP fills in its first configured format, which could be transient.

This request encrypts both identifiers and requires an HTTPS endpoint.

```rust
# use saml_rs::{IdentityProvider, NameId, SamlError, SpDescriptor};
# fn start(idp: &IdentityProvider, sp: &SpDescriptor, current: &NameId, new_value: &str) -> Result<(), SamlError> {
use saml_rs::{IdentifierEncryptionPolicy, StartNameIdManagement};

let options = StartNameIdManagement::new()
	.require_https()
	.identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
let started = idp.service_provider(sp)
	.change_name_id(current, new_value)
	.redirect_with(options)?;
let snapshot = started.pending.snapshot();
let location = started.outbound.redirect_url()?;
# Ok(()) }
```

If the SP accepts SOAP, the IdP can call `.soap(encryption, channel)?`
instead of `.redirect_with(options)?`. Send `started.request()` over the
channel you specified and pass the response envelope to `started.finish`.
The saml-rs SP supports only HTTP-Redirect for this exchange.

## Verify the exchange

For both messages, pass the raw query to `Inbound::redirect` without URL decoding.
If you use a replay cache, set `SamlValidationContext::with_replay_retention` on both validation contexts.

At the receiving provider, call `receive_name_id_management_redirect` and handle the result.

- For `NameIdManagementReceipt::Refused(refused)`, send `refused.response()`.
- For `NameIdManagementReceipt::Request(request)`, look up the identifier under the verified issuer.
  If you recognize it, apply the change before reporting success.
  Call `respond_name_id_management_redirect` with the outcome. For an unknown identifier, use an error status.

At the initiating provider, restore the pending request from the browser session's snapshot.
Verify the response before you mark the change as confirmed.

```rust
# use saml_rs::{IdpDescriptor, PendingManageNameIdRequestSnapshot, SamlError, SamlValidationContext, ServiceProvider};
# fn finish(sp: &ServiceProvider, idp: &IdpDescriptor, snapshot: PendingManageNameIdRequestSnapshot, query: String, validation: SamlValidationContext<'_>) -> Result<(), SamlError> {
use saml_rs::{Inbound, PendingManageNameIdRequest};

let pending = PendingManageNameIdRequest::from_snapshot(snapshot)?;
sp.finish_name_id_management_redirect(idp, &pending, Inbound::redirect(query), validation)?;
# Ok(()) }
```

If the IdP started the exchange, pass the SP descriptor to the same method.

## End the relationship

If you also need to end sessions, send [Single Logout](single-logout.md)
first. After you send a termination request, you must not send a logout
request for that relationship.

Either role can call `.terminate_name_id(current).redirect()?` on the
selected peer. On receipt, retire the identifier and keep active sessions.
See [Application duties](../reference/conformance/name-id-management.md#application-duties)
for how each provider updates its records.
