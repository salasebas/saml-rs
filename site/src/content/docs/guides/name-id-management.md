---
title: "Name identifier management"
description: "Change the NameID issued by an IdP, update the SPProvidedID supplied by an SP, or end the identifier relationship."
---

Use the current `NameId` with its format, qualifiers, and latest `SPProvidedID`.
You cannot change or terminate a transient identifier.

For HTTP-Redirect, configure both providers with signing credentials and publish
their HTTPS endpoints in metadata. Use `SpConfigBuilder::manage_name_id_redirect_service`
on the SP and `IdpConfigBuilder::manage_name_id_service` with
`ManageNameIdService::redirect` on the IdP.

## Change the SP's identifier

Ask the IdP to include a new `SPProvidedID` with the same `NameID` in future
assertions. Store the snapshot and the proposed change with the browser
session on the server. Redirect the browser to `location`.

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

To replace the `NameID` value and keep the format and qualifiers, start the
exchange at the IdP. If the original identifier had no `Format`, pass
`current.clone().with_format(NameIdFormat::Unspecified)` when preparing the identifier
for a change or termination. Otherwise the IdP supplies its first configured
format, which may be a different or transient identifier format.

This example also refuses an HTTP endpoint.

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

On the receiving side, pass the raw query to
`receive_name_id_management_redirect` with `Inbound::redirect` and your
validation settings. For `NameIdManagementReceipt::Refused`, send the
response from `refused.response()`. For `NameIdManagementReceipt::Request`,
look up the identifier for the verified issuer and apply the change.
Call `respond_name_id_management_redirect` with an error status for an
unknown identifier. Report success only after you apply the change.

On the initiating side, restore the snapshot for the browser session.
Pass the raw response query without URL decoding. If you use a replay cache,
set `SamlValidationContext::with_replay_retention` for both messages.

```rust
# use saml_rs::{IdpDescriptor, PendingManageNameIdRequestSnapshot, SamlError, SamlValidationContext, ServiceProvider};
# fn finish(sp: &ServiceProvider, idp: &IdpDescriptor, snapshot: PendingManageNameIdRequestSnapshot, query: String, validation: SamlValidationContext<'_>) -> Result<(), SamlError> {
use saml_rs::{Inbound, PendingManageNameIdRequest};

let pending = PendingManageNameIdRequest::from_snapshot(snapshot)?;
sp.finish_name_id_management_redirect(idp, &pending, Inbound::redirect(query), validation)?;
# Ok(()) }
```

The IdP uses the same method with the SP descriptor. Record the change as
confirmed only after the method succeeds.

## End the relationship

If you also need to end sessions, send [Single Logout](single-logout.md)
first. After you send a termination request, you must not send a logout
request for that relationship.

Either role can call `.terminate_name_id(current).redirect()?` on the
selected peer. On receipt, retire the identifier and keep active sessions.
See [Application duties](../reference/conformance/name-id-management.md#application-duties)
for how each provider updates its records.
