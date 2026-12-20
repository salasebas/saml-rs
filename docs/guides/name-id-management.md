# Change or retire a NameID

An IdP can change the `NameID` value. An SP can change its `SPProvidedID`
with `sp.identity_provider(idp).change_sp_provided_id(current, "alias-42")`.
Either provider can terminate the relationship.

Use the latest `NameId` with its format, qualifiers, and `SPProvidedID`.

- Transient identifiers support none of these operations.
- An `entity` identifier requires an absolute URI of at most 1024 characters,
  collapsed whitespace, and no qualifiers. An SP can only terminate it.
- If the original format was absent, pass
  `current.clone().with_format(NameIdFormat::Unspecified)` at the IdP.
  Otherwise the IdP can fill in a transient format.

## Configure HTTP-Redirect

Configure signing credentials and publish HTTPS endpoints on both sides.
Use `SpConfigBuilder::manage_name_id_redirect_service` on the SP and
`IdpConfigBuilder::manage_name_id_service` with `ManageNameIdService::redirect`
on the IdP. For separate response routes, replace those registrations with
`manage_name_id_redirect_service_with_response_location` and
`ManageNameIdService::redirect_with_response_location` respectively.

## Send a change

`redirect()` signs the request but leaves both identifiers visible. To
encrypt them, publish the recipient's encryption certificate and use
`redirect_with`.

```rust
use saml_rs::{
	IdentifierEncryptionPolicy, IdentityProvider, ManageNameIdRequest, NameId,
	SamlError, SpDescriptor, StartNameIdManagement, Started,
};

fn replace_name_id(
	idp: &IdentityProvider,
	sp: &SpDescriptor,
	current: &NameId,
	new_value: &str,
) -> Result<Started<ManageNameIdRequest>, SamlError> {
	let options = StartNameIdManagement::new()
		.require_https()
		.identifier_encryption(IdentifierEncryptionPolicy::EncryptIdentifiers);
	idp.service_provider(sp)
		.change_name_id(current, new_value)
		.redirect_with(options)
}
```

Save `started.pending.snapshot()` and the proposed change in the server-side
session. Redirect the browser to `started.outbound.redirect_url()?`.

## Verify the exchange

Pass each raw query to `Inbound::redirect` without decoding it. With a replay
cache, set `with_replay_retention` on both validation contexts.

1. At `Location`, call `peer.receive_name_id_management(validation)`
   then `.redirect_with(input, ReceiveNameIdManagement::new().require_https())?`.
   For `NameIdManagementReceipt::Refused`, send `refused.response()` unchanged.
2. For `Request`, look up the identifier under the verified issuer.
   Apply a recognized change before reporting success. Return an error status
   for an unknown identifier. Send the result of
   `peer.respond_name_id_management(&request, &status)` followed by
   `.redirect_with(RespondNameIdManagement::new().require_https())?`.
   Both steps otherwise allow HTTP if the peer advertises only HTTP.
3. At `ResponseLocation` or the shared URL, restore the request with
   `PendingManageNameIdRequest::from_snapshot(snapshot)?`. Confirm the change
   only after `peer.finish_name_id_management(&pending, validation).redirect(input)?`
   succeeds.

Only the saml-rs IdP supports SOAP here. For a SOAP-capable SP, start with
`.soap(encryption, channel)?`, send `started.request()`, and pass the reply
to `started.finish`. On receipt, pass the actual channel protection to
`peer.receive_name_id_management(validation).soap(envelope, channel)?`.
Return the refusal or the signed reply on the same exchange.

## End the relationship

Send [Single Logout](single-logout.md) first if you need to end sessions.
After sending `peer.terminate_name_id(current).redirect()?`, never send
logout for that relationship. On receipt, retire the identifier and keep
active sessions. See the [record updates for each role](../conformance/name-id-management.md#application-duties).
