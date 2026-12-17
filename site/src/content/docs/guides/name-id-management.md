---
title: "Name identifier management"
description: "Change the NameID issued by an IdP, update the SPProvidedID supplied by an SP, or end the identifier relationship."
---

The SP can change its `SPProvidedID`. The IdP can replace the `NameID` value.
Either provider can end the relationship. Transient identifiers support none of these operations.

An `entity` identifier must be an absolute URI of at most 1024 characters
with collapsed whitespace and no qualifiers. Only the IdP can change its
value. The SP can terminate it, but trying to set an `SPProvidedID` returns
`SamlError::ProtocolProfile` when you send the request.

Use the current `NameId`, including its format, qualifiers, and latest `SPProvidedID`.
For HTTP-Redirect, configure signing credentials on both providers.
Publish each provider's HTTPS endpoint in metadata.

- On the SP, use `SpConfigBuilder::manage_name_id_redirect_service`.
- On the IdP, pass `ManageNameIdService::redirect` to `IdpConfigBuilder::manage_name_id_service`.

By default, each provider receives requests and responses at the same URL.
To receive responses on a separate route, replace the single-URL registration
with the corresponding call below. Calling both methods adds two endpoints.

```rust
# use saml_rs::{EndpointUrl, IdpConfigBuilder, ManageNameIdService, SamlError, SpConfigBuilder};
# fn routes(sp: SpConfigBuilder, idp: IdpConfigBuilder) -> Result<(SpConfigBuilder, IdpConfigBuilder), SamlError> {
let sp = sp.manage_name_id_redirect_service_with_response_location(
    EndpointUrl::try_new("https://sp.example.com/manage")?,
    EndpointUrl::try_new("https://sp.example.com/reply")?,
);
let idp = idp.manage_name_id_service(ManageNameIdService::redirect_with_response_location(
    EndpointUrl::try_new("https://idp.example.com/manage")?,
    EndpointUrl::try_new("https://idp.example.com/reply")?,
));
# Ok((sp, idp)) }
```

Publish the updated metadata. Route requests at `Location` to
`receive_name_id_management` and responses at `ResponseLocation` to
`finish_name_id_management`. SOAP replies use the original exchange.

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

At the receiving provider, look up the identifier under the verified issuer.
If you recognize it, apply the change before reporting success. For an unknown
identifier, return an error status. If the library refuses the request, send
its response without applying a change.

This IdP requires HTTPS for both automatic refusals and explicit answers.
By default, both operations prefer HTTPS and allow HTTP when the peer
publishes only HTTP endpoints.

```rust
# use saml_rs::{IdentityProvider, ManageNameIdRequest, SamlError, SamlValidationContext, SpDescriptor};
# fn answer(idp: &IdentityProvider, sp: &SpDescriptor, query: String, validation: SamlValidationContext<'_>, apply: impl FnOnce(&ManageNameIdRequest) -> saml_rs::Status) -> Result<(), SamlError> {
use saml_rs::{Inbound, NameIdManagementReceipt, ReceiveNameIdManagement, RespondNameIdManagement};

let peer = idp.service_provider(sp);
let receipt = peer.receive_name_id_management(validation)
	.redirect_with(Inbound::redirect(query), ReceiveNameIdManagement::new().require_https())?;
let response = match receipt {
	NameIdManagementReceipt::Request(request) => {
		let status = apply(request.message());
		peer.respond_name_id_management(&request, &status)
			.redirect_with(RespondNameIdManagement::new().require_https())?
	}
	NameIdManagementReceipt::Refused(refused) => refused.response().clone(),
};
let location = response.redirect_url()?;
# Ok(()) }
```

An SP can use the same calls on `sp.identity_provider(idp)`.
For SOAP at the IdP, call `peer.receive_name_id_management(validation).soap(envelope, channel)?`.
Pass the actual channel protection. Return the refusal or the result of
`peer.respond_name_id_management(&request, &status).soap()?` on the same HTTP exchange.

At the initiating provider, restore the pending request from the browser session's snapshot.
Verify the response before you mark the change as confirmed.

```rust
# use saml_rs::{IdpDescriptor, PendingManageNameIdRequestSnapshot, SamlError, SamlValidationContext, ServiceProvider};
# fn finish(sp: &ServiceProvider, idp: &IdpDescriptor, snapshot: PendingManageNameIdRequestSnapshot, query: String, validation: SamlValidationContext<'_>) -> Result<(), SamlError> {
use saml_rs::{Inbound, PendingManageNameIdRequest};

let pending = PendingManageNameIdRequest::from_snapshot(snapshot)?;
let relay_state = sp.identity_provider(idp)
	.finish_name_id_management(&pending, validation)
	.redirect(Inbound::redirect(query))?;
# Ok(()) }
```

If the IdP started the exchange, use the same calls on `idp.service_provider(sp)`.

## End the relationship

If you also need to end sessions, send [Single Logout](single-logout.md)
first. After you send a termination request, you must not send a logout
request for that relationship.

Either role can call `.terminate_name_id(current).redirect()?` on the
selected peer. On receipt, retire the identifier and keep active sessions.
See [Application duties](../reference/conformance/name-id-management.md#application-duties)
for how each provider updates its records.
