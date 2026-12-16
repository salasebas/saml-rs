# Upgrade browser bindings and pending requests

[Upgrade guide](README.md)

## Replace BrowserInput with Inbound

Replace `BrowserInput<Message>` variants with `Inbound` constructors. The
receive or finish call infers the message type. Match on `input.binding()`.
Unsupported message and binding pairs no longer compile.

| Binding | Constructor | Bound for generic helpers |
| --- | --- | --- |
| Redirect | `Inbound::redirect(query)` with the original query for signature verification | `RedirectMessage` |
| POST | `Inbound::post(fields)` | `PostMessage` |
| SimpleSign | `Inbound::simple_sign(fields)` | `PostMessage` |
| Artifact | `Inbound::artifact(delivered, resolved)` | |
| SOAP | `Inbound::soap(envelope, channel)` replaces `soap_with_channel` | `SoapMessage` |

Replace `simple_sign_body(body)` with parsed fields. Preserve duplicates.
For the old `soap(envelope)`, pass `SoapChannel::unattested()` as the
channel. The message then needs an XML signature.

```rust
use saml_rs::{FormField, Inbound, SsoResponse};

fn input(form: Vec<(String, String)>) -> Inbound<SsoResponse> {
	let fields = form.into_iter().map(|(k, v)| FormField::new(k, v)).collect();
	Inbound::simple_sign(fields)
}
```

| Removed call | Replacement |
| --- | --- |
| `Received::new`, `Received::with_relay_state` | Use the receive operation's result. |
| `PostForm::new` | `Outbound::post_form` |
| `AcsEndpoint::mark_default()` | `AcsEndpoint::with_default()` |
| `as_binding()` on SSO, logout, and name ID management bindings | `Binding::from(binding)` |

`NameIdManagementBinding::try_from(binding)` accepts Redirect and SOAP.
Other bindings return `SamlError::UnsupportedBinding`.

## Preserve RelayState

Replace `RelayStateParam` with `RelayState`. Pass
`RelayState::try_new(value)?` to `relay_state` setters. Getters return
`Option<&RelayState>`. Replace `as_deref()` with `map(RelayState::as_str)`.
`RelayStateMismatch` fields and `finish_name_id_management_redirect` use
`Option<RelayState>`.

| Old parameter | Request setter | Stored `Option<String>` |
| --- | --- | --- |
| `Absent` | Omit the setter. | `None` |
| `PresentEmpty` | `.relay_state(RelayState::try_new("")?)` | `Some(String::new())` |
| `PresentValue(value)` | `.relay_state(value)` | `Some(value.as_str().to_owned())` |

`respond_sso` and `respond_sso_artifact` echo the request's exact value.
Calling `RespondSso::relay_state` when the request carried one returns
`SamlError::ProtocolProfile`. Set it only for unsolicited responses or when
`request.relay_state()` is `None`.

If either message uses a form, encode lone CR or LF characters and XML-invalid
characters before starting the request. POST, SimpleSign, and artifact forms
reject them with `SamlError::RelayStateNotRepresentable`. If a Redirect
request already carries such a value, use another permitted delivery that
preserves it. Custom forms must escape tabs and both characters of CRLF
pairs as character references, as `PostForm::to_html_document` does.

## Restore pending requests

Take pending state from the start operation or rebuild it with
`from_snapshot`. Replace `PendingSnapshot<Message>` and its constructors
with the matching snapshot's `new`. Assign optional fields afterward.
Use `..` when destructuring.

| Snapshot | Required arguments in order | Optional fields |
| --- | --- | --- |
| `PendingAuthnRequestSnapshot` | `request_id`, `idp_entity_id`, `acs_binding`, `acs_url` | `relay_state`, `acs_index`, `acs_is_default` |
| `PendingLogoutRequestSnapshot` | `request_id`, `peer_entity_id`, `request_binding` | `relay_state`, `not_on_or_after` |
| `PendingManageNameIdRequestSnapshot` | `request_id`, `peer_entity_id` | `relay_state` |

Rename `id` to `request_id` in storage and accessors. Drop unlisted fields
after these conversions.

- For SSO, rename `peer_entity_id` to `idp_entity_id`. Keep `acs_binding`,
  which duplicated `expected_binding`. Replace `response_binding()` with
  `acs().binding()`. Get the request binding from your `StartSso` options.
- For logout, copy `expected_binding` into `request_binding`. Replace
  `response_binding()` with `request_binding()`. Move the session authority's
  `expires_at` to `not_on_or_after` and use `not_on_or_after()`. For a
  participant, use `None`. SOAP logout with RelayState returns `ProtocolProfile`.
- Pending name ID management requests always use Redirect. Remove both binding accessors.

`Pending::try_new`, `with_request_binding`, `with_issue_instant`, and
`with_expiration` are gone. Store custom issue and expiry times separately.

If you look up pending requests by RelayState, call
`input.unverified_relay_state()?` before removing a record. It rejects
duplicate RelayState fields. Use the value only to locate a live request
for this browser session. Never trust it as an identity or return URL.
Pass the same input to the finish operation for verification and correlation.

## Select endpoints

`start_sso` sets the target and `Destination` to the first HTTPS
`SingleSignOnService` for the binding. Without HTTPS it uses the first
matching endpoint. Set `StartSso::require_https()` to fail with
`ProtocolProfile` instead. `IdpMetadata::single_sign_on_location` still
returns the first match regardless of scheme.

If a `StartSso::extension` contains `ds:Signature` at any depth, use
`StartSso::post()` or SimpleSign. Redirect returns `SignedContentOnRedirect`.

Use the handler's configured URL for both receiving checks. Never derive
it from the SAML message. Unpublished URLs return `RecipientEndpointNotPublished`.

- Pass the published SOAP artifact resolution URL as the third argument to
  `idp.answer_artifact_resolve(&sp, envelope, &received_at, &mut issued, channel)?`.
  A different `Destination` yields `Success` without a message and
  `ArtifactRelease::Withheld(ArtifactWithheld::DestinationMismatch)`.
- For `finish_sso` and `finish_sso_with_outstanding_logout`, set
  `SamlValidationContext::with_recipient_endpoint` when several assertion
  consumers share a binding. Both methods now check any `Destination` and
  the bearer `Recipient` against that URL. They default to the pending
  request's assertion consumer. Any published consumer for the pending
  binding qualifies. If permissions differ, compare the handler URL with
  the location of `pending.acs()` yourself.

## Check Redirect parameters

Remove `SAMLRequest`, `SAMLResponse`, `SAMLart`, `RelayState`, `SigAlg`,
`Signature`, and `SAMLEncoding` from Redirect and artifact endpoint queries.
These names trigger `SamlError::Invalid` even after percent-encoding or
extra leading question marks.

Redirect receivers and `DeliveredArtifact::from_query` now decode parameter
names and reject non-UTF-8 values they read with `Invalid`. Omit
`SAMLEncoding` or send
`urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE` once.
Redirect rejects other values with `Unsupported` and duplicates with
`DuplicateBindingParameter`, even during RelayState lookup.

## Handle missing signatures and SSO refusals

Redirect and SimpleSign treat `SigAlg` alone as unsigned at the binding
level. With `Signature` alone, Redirect returns `Invalid` and SimpleSign
returns `MissingBindingParameter { name: "SigAlg" }` instead of `MissingSigAlg`.

Without a SimpleSign signature, HTTP-POST rules apply.

- For unsigned login requests, `receive_sso` returns a request marked
  `MessageAuthentication::Unauthenticated` unless policy requires a signature.
  Then it returns `AuthnRequestRefused` with reason `Unsigned`.
- Logout requires a verified XML signature. Successful SSO requires XML
  signatures over the response or every assertion, subject to your signature
  policies. Missing signatures return `SignatureMissing`. Set
  `ReplayPolicy::RequireCache` for SSO to avoid `ReplayCacheRequired`.
- XML signatures leave RelayState unauthenticated. Assertion signatures
  alone also leave response fields unauthenticated. Set
  `ResponseSignaturePolicy::RequireSigned` to reject assertion-only coverage
  with `SignedReferenceMismatch`. To require SimpleSign itself, reject sessions
  where `binding_signature_algorithm_uri()` returns `None`.

Both SSO finish methods now report validation errors and refusals before
`RelayStateMismatch`. Handle `StatusNotSuccess { status, .. }` as failed
login even for an unsigned refusal or one without `InResponseTo`. An absent
ID establishes no correlation. A present ID must match. Successful responses
still need the request's RelayState.

## Check browser message encodings

Ask peers to send UTF-8 and omit the XML encoding or declare it accurately.
Recompute binding signatures after changes. Redirect, POST, and SimpleSign
now honor the XML declaration.

- A UTF-8 or UTF-16 byte order mark requires a matching encoding if declared.
  Without a mark, supported names are `UTF-8` (default), `US-ASCII`, and
  `ISO-8859-1`, case-insensitively. Unsupported encodings and non-ASCII
  bytes declared as ASCII return `SamlError::Xml` before verification.
- UTF-8 mislabeled as ISO-8859-1 can silently change text even with a valid
  Redirect signature. Signed SimpleSign rejects UTF-16 and non-ASCII
  ISO-8859-1 with `Unsupported`.
- If your `SchemaValidator` passes decoded string bytes to an XML parser,
  specify UTF-8. The declaration still names the original encoding.
