---
title: "Service provider"
description: "Start a browser login, verify the response, and link the user to a local account."
---

To sign users in through an identity provider (IdP), configure your service provider (SP)
with a signing credential and an HTTP-POST assertion consumer service (ACS).
Get the IdP's metadata signing certificate from a trusted source independent of the metadata.

For a manual test with Microsoft Entra ID, Okta, or Google Workspace, follow the
[hosted Axum walkthrough](https://github.com/salasebas/saml-rs/blob/main/examples/axum-sp/hosted.md).

## Calls

The example combines two HTTP handlers. Supply the session store, browser
response, and [replay cache](#replay) in your application.

1. Verify the IdP metadata. Generate a random `RelayState` for each login.
2. Save the pending request in the browser's server-side session before you send the form.
3. At the POST ACS, keep every field, including duplicates. Use the unverified
   `RelayState` only to find the pending request for that browser.
4. Pass the same input and the configured public URL of the receiving route to the SP.
5. Use the verified session to [identify the account](#identify-the-account) and [limit its lifetime](#cap-the-application-session).

```rust
# use saml_rs::{
#     AcsEndpoint, AttributeNameFormat, CertificatePem, Credentials, EndpointUrl, IdpDescriptor, Inbound, SsoResponseBinding,
#     PendingAuthnRequest, PendingAuthnRequestSnapshot, RelayState, ReplayCache, ServiceProvider,
# };
# fn store_with_session(state: &RelayState, snapshot: PendingAuthnRequestSnapshot) {}
# fn send_to_browser(html: String, headers: &[saml_rs::HttpHeader]) -> Result<(), saml_rs::SamlError> { unimplemented!() }
# fn take_live_for_browser(key: &RelayState) -> Option<PendingAuthnRequestSnapshot> { unimplemented!() }
# fn sign_in(
#     credentials: Credentials,
#     idp_metadata_xml: &str,
#     metadata_signing_cert: CertificatePem,
#     mut replay_cache: impl ReplayCache,
#     state: RelayState,
#     pairs: Vec<(String, String)>,
# ) -> Result<(), Box<dyn std::error::Error>> {
let acs = EndpointUrl::try_new("https://sp.example.com/acs")?;
let sp = ServiceProvider::builder("https://sp.example.com/metadata")
	.acs_endpoint(AcsEndpoint::new(SsoResponseBinding::Post, acs.clone()))
	.credentials(credentials)
	.build()?;

let idp = IdpDescriptor::from_signed_metadata(
	"https://idp.example.com/metadata",
	idp_metadata_xml,
	&[metadata_signing_cert],
)?;

let provider = sp.identity_provider(&idp);
let started = provider.login().relay_state(state.clone()).post()?;
store_with_session(&state, started.pending.into_snapshot());
let html = started.outbound.post_form()?.to_html_document();
send_to_browser(html, started.outbound.headers())?;

let input = Inbound::post_pairs(pairs);
let key = input.unverified_relay_state()?.ok_or("missing RelayState")?;
let snapshot = take_live_for_browser(&key).ok_or("no live login for this browser")?;
let pending = PendingAuthnRequest::from_snapshot(snapshot)?;
let session = provider.finish_login(&pending)
	.recipient_endpoint(acs)
	.inbound(input, &mut replay_cache)?;

let fields = session.attributes().in_format(&AttributeNameFormat::Basic);
let mail = fields.require_text("mail")?;
if mail.is_empty() {
	return Err("empty mail attribute".into());
}
let roles = fields.text_values("role")?;
let display_id = session.name_id_value();
let indexes = session.session_indexes();
# Ok(()) }
```

Send the form as HTML with all outbound headers. For one login use
`provider.login()`. For reusable options, pass a `StartSso` to `sp.start_sso(&idp, options)?`.

If you only have a URL string, use `.acs_post(url)`. A second `.acs_post`
replaces that URL. Each `.acs_endpoint` appends an endpoint. Keep the
registration order and mark an explicit default with `.with_default()`
when the first eligible ACS should not be the default.

Implement `take_live_for_browser` as an atomic removal after you check the
browser cookie. The [Axum example](https://github.com/salasebas/saml-rs/blob/main/examples/axum-sp/src/handlers.rs)
uses a separate cookie secret for each login. The [paired IdP](identity-provider-sso.md#calls)
sends one mail address and optional roles in the Basic format.
[Configure the names and formats](#map-attribute-names-to-your-fields) for your IdP.

The SP prefers HTTPS but accepts HTTP if the IdP offers no HTTPS endpoint
for the chosen binding. To require HTTPS, use `provider.login().require_https().post()?`.

`finish_login` uses the SP clock and defaults to five minutes of clock skew
and the pending ACS. For zero skew, call `.clock_skew(ClockSkew::strict())`
before you pass the response. To set the [receiving URL](#receive-post-and-simplesign-forms),
call `.recipient_endpoint(public_acs)`.

### Test the login redirect

In application tests, pass the complete `Location` header to
[`TestIdp`](https://github.com/salasebas/saml-rs/blob/main/crates/saml-rs-test/README.md)
with `idp.respond_to_redirect(location, outcome)?`. The helper checks the
configured endpoint and its fixed query parameters before it verifies the
request. Submit the returned form with the pending cookie and check access
to a protected route. Use `idp.respond(query, outcome)?` only to test a raw
query without checking the destination.

### Restore the pending request

The SP trusts the snapshot to identify the request. If the browser carries the
snapshot, authenticate it before use. Enable [`serde`](../reference/features.md#serialize-pending-snapshots-with-serde)
to store snapshots as JSON.

If you use `RelayState` to locate a pending login on a POST-only route, treat
it as an unverified key. Never use it as an identity or return URL.

1. Build `let input = Inbound::post_pairs(pairs);` from all decoded name and value pairs.
2. Use `input.unverified_relay_state()?` to look up the pending login. Check the browser cookie before you remove the record.
3. Verify the same input at the receiving URL as in [Calls](#calls).

### Accept an IdP-initiated login

Use `provider.accept_unsolicited_login().post(form_fields, cache)?` only on a
route configured for IdP-initiated login. Never retry a failed response as an
unsolicited login. The SP expects the default ACS for the response binding.
You can set `recipient_endpoint` and `clock_skew` here too.

If several IdPs share a POST route for unsolicited login, use the issuer
only to look up a trusted descriptor. Never fetch metadata from the issuer URL.
Pass the route's configured public URL as `acs`.

```rust
# use saml_rs::{EndpointUrl, IdpDescriptor, Inbound, ReplayCache, SamlError, ServiceProvider, SsoResponse, SsoSession};
# fn accept(sp: &ServiceProvider, trusted: &std::collections::HashMap<String, IdpDescriptor>,
# input: Inbound<SsoResponse>, acs: EndpointUrl, cache: &mut dyn ReplayCache) -> Result<SsoSession, SamlError> {
let session = sp.accept_unsolicited_login()
    .resolve_with(|issuer| trusted.get(issuer))
    .recipient_endpoint(acs)
    .inbound(input, cache)?;
# Ok(session) }
```

The SP verifies the response with the selected IdP. For SimpleSign,
HTTP-Artifact, or [outstanding logout checks](single-logout.md), select
the IdP first with `sp.identity_provider(&idp)`.

## Choose the request binding and the response ACS

Match the request to a `SingleSignOnService` in the IdP metadata. The
[paired IdP](identity-provider-sso.md#calls) publishes HTTP-POST. Use
`provider.login().post()` there. Use `provider.login().simple_sign()?` for HTTP-POST-SimpleSign.

For an IdP that publishes HTTP-Redirect, send the request by Redirect and
ask for HTTP-POST at your assertion consumer service (ACS). POST is the
default response binding even when the request uses Redirect.

```rust
# use saml_rs::{IdpDescriptor, SamlError, ServiceProvider};
# fn start(sp: &ServiceProvider, idp: &IdpDescriptor) -> Result<(), SamlError> {
let started = sp.identity_provider(idp).login().redirect()?;
let location = started.outbound.redirect_url()?;
# Ok(()) }
```

[Store the pending request](../reference/features.md#serialize-pending-snapshots-with-serde)
before redirecting the browser to `location`. Send the URL unchanged with
the headers from `started.outbound.headers()`. Use `finish_login` on return
as in [Calls](#calls).

### Customize the request

Set options on `login()` before you choose Redirect, POST, or SimpleSign.
For example, to ask the selected IdP to authenticate the user without a proxy,
set the proxy count to zero.

```rust
# use saml_rs::{IdentityProviderPeer, SamlError, Scoping};
# fn start(provider: IdentityProviderPeer<'_>) -> Result<(), SamlError> {
let mut scope = Scoping::default();
scope.proxy_count = Some(0);
let started = provider.login()
	.provider_name("Library")
	.scoping(scope)
	.redirect()?;
# Ok(()) }
```

Use `.extension(element)` once per XML element, in the order the IdP expects.
If an extension contains an XML signature, use POST. Redirect refuses signed content.

### Set authentication requirements

Add `.force_authentication()` to ask for a fresh login or `.passive()` to
prevent a login prompt. With both, the IdP must authenticate the user
again without a prompt or refuse the login. To enforce an age limit, check
`authn_instant()` on the accepted authentication statements.
Use `.relay_state(state)` to send a `RelayState`.

Use `.requested_authn_context(context)` to ask the IdP for a context.
Even with `AuthnContextComparison::Exact`, this leaves the SP's response checks unchanged.

To require a specific authentication context, give the IdP the references
you accept. This example assumes both parties use the REFEDS MFA profile.

```rust
# use saml_rs::{AuthnContextComparison, AuthnContextReference, IdpDescriptor, RequestedAuthnContext, SamlError, ServiceProvider};
# fn start(sp: &ServiceProvider, idp: &IdpDescriptor) -> Result<(), SamlError> {
let mfa = AuthnContextReference::class("https://refeds.org/profile/mfa")?;
let required = RequestedAuthnContext::try_new(AuthnContextComparison::Exact, [mfa])?;
let started = sp.identity_provider(idp)
	.login()
	.require_exact_authn_context(required)
	.redirect()?;
# Ok(()) }
```

The pending request keeps the references. `finish_login` returns
`SamlError::AuthnContextMismatch` if no validated authentication statement
in the selected assertion matches one. Before you enable this check, upgrade
every instance that reads [stored requests](../reference/features.md#serialize-pending-snapshots-with-serde).

### Request a specific account or identifier format

To require a known account, use `provider.login().require_subject(stored.clone()).post()?`
with the stable `NameId` for this IdP. Confirm that the IdP accepts a requested
`Subject`. The request sends the identifier in plaintext and omits `NameIDPolicy`.
HTTP-Redirect exposes the identifier in the URL. If the assertion omits the
identifier or names another account, login fails with `SamlError::ProtocolProfile`.

Otherwise, the IdP chooses the format unless you set `SpConfigBuilder::name_id_format`.
If you request `NameIdFormat::Persistent`, the IdP must issue a persistent
identifier or refuse login.

To choose a format before building the SP, call `IdpDescriptor::select_name_id_format`
with the formats you accept, in preference order. Pass the `Selected` format to
`name_id_format` first. The builder appends each format and requests the first.
`NoMatch` means the IdP lists other formats. `NotAdvertised` means the IdP lists
none. Neither result changes the request.

For saml2int, follow [SDP-SP04](../reference/conformance/web-browser-sso-generation.md#application-duties)
and use `provider.login().omit_name_id_policy().redirect()?`. The IdP can choose a
different format from the one in metadata. This option conflicts with
`.sp_name_qualifier(affiliation)`, which requests an identifier in the affiliation's
namespace. If you send `NameIDPolicy`, leave `Format` unset
and keep `NameIdCreationPolicy::AllowCreate` to send `AllowCreate="true"`.

### Select attributes and the response endpoint

Use `.attribute_consuming_service_index(index)` to select the set of
attributes you want. Publish the mapping with
`.attribute_consuming_service(service)` on the SP builder before you share its metadata with the IdP.

If the IdP chooses the registered endpoint, call `.omit_acs_url()` to send
only `ProtocolBinding`. The `.acs_index(index)` option takes precedence.
The pending request keeps the local default for the binding. If the IdP uses
another endpoint, call `provider.finish_login(&pending).recipient_endpoint(public_acs)`.
If the handlers grant different access, compare the pending ACS with the
handler's URL before you accept the login.

Use `.acs_index(index)` to select the response endpoint. This SP keeps
its POST endpoint and adds a SimpleSign endpoint at index 7.

```rust
# use saml_rs::{AcsEndpoint, Credentials, IdpDescriptor, SamlError, ServiceProvider};
# fn indexed(idp: &IdpDescriptor, credentials: Credentials) -> Result<(), SamlError> {
let sp = ServiceProvider::builder("https://sp.example.com/metadata")
	.acs_post("https://sp.example.com/acs")
	.credentials(credentials)
	.acs_endpoint(AcsEndpoint::simple_sign("https://sp.example.com/acs/simple")?.with_index(7))
	.build()?;
let started = sp.identity_provider(idp).login().acs_index(7).redirect()?;
# Ok(()) }
```

The index replaces both `AssertionConsumerServiceURL` and `ProtocolBinding`
on the wire. An unknown index fails with `SamlError::MissingMetadata`.
Adding `.response_binding(SsoResponseBinding::Post)` here conflicts with
index 7 and fails with `SamlError::Invalid` before the redirect.

## Receive POST and SimpleSign forms

On a URL published for both bindings, keep every decoded form field,
including duplicates. A `Signature` field requires SimpleSign processing
even if its value is empty. At the ACS, also check the saved binding.
A SimpleSign response can arrive without a detached signature.

```rust
# use saml_rs::{EndpointUrl, IdentityProviderPeer, Inbound, PendingAuthnRequest, ReplayCache, SamlError, SsoResponseBinding};
# fn shared(provider: IdentityProviderPeer<'_>, pending: &PendingAuthnRequest, pairs: Vec<(String, String)>, cache: &mut dyn ReplayCache, public_acs: EndpointUrl) -> Result<(), SamlError> {
let input = if pending.acs().binding() == SsoResponseBinding::SimpleSign
	|| pairs.iter().any(|(name, _)| name == "Signature")
{
	Inbound::simple_sign_pairs(pairs)
} else {
	Inbound::post_pairs(pairs)
};
let session = provider.finish_login(pending)
	.recipient_endpoint(public_acs)
	.inbound(input, cache)?;
# Ok(()) }
```

Set `public_acs` to the public URL of the receiving route from trusted
configuration. It must be a published ACS for the pending binding. Without
that override, `finish_login` uses the pending ACS location.

On the dedicated route at index 7, always select SimpleSign.

```rust
# use saml_rs::{EndpointUrl, FormField, IdentityProviderPeer, PendingAuthnRequest, ReplayCache, SamlError};
# fn dedicated(provider: IdentityProviderPeer<'_>, pending: &PendingAuthnRequest, fields: Vec<FormField>, cache: &mut dyn ReplayCache) -> Result<(), SamlError> {
let acs = EndpointUrl::try_new("https://sp.example.com/acs/simple")?;
let session = provider.finish_login(pending).recipient_endpoint(acs).simple_sign(fields, cache)?;
# Ok(()) }
```

Without `Signature`, the library applies POST signature rules and still
checks the SimpleSign destination. Both routes require a replay cache.
A binding mismatch returns `SamlError::UnsupportedBinding`.
A checked error response returns `SamlError::StatusNotSuccess`. On either
error, stop the login. Never retry a rejected form as POST.

## Resolve an HTTP-Artifact response

Publish an `AcsEndpoint::artifact` with `SpConfig::builder`. Request it with
`provider.login().response_binding(SsoResponseBinding::Artifact).redirect()?`.
The browser returns a reference to the message. Resolve that reference at
the configured IdP before you accept the login.

```rust
# use saml_rs::{DeliveredArtifact, IdentityProviderPeer, PendingAuthnRequest, ReplayCache, SamlError, SoapChannel, SoapRequest};
# use std::time::Duration;
# fn resolve(provider: IdentityProviderPeer<'_>, pending: &PendingAuthnRequest, query: &str, retention: Duration, channel: SoapChannel, cache: &mut dyn ReplayCache, send: impl FnOnce(&SoapRequest) -> Result<String, SamlError>) -> Result<(), SamlError> {
let delivered = DeliveredArtifact::from_query(query)?;
let resolution = provider
    .resolve_artifact(delivered.artifact(), retention)
    .soap(channel, cache)?;
let envelope = send(resolution.request())?;
let message = resolution.finish(&envelope)?;
let session = provider.finish_login(pending).artifact(delivered, message, cache)?;
# Ok(()) }
```

For a form, use `DeliveredArtifact::from_form(&fields)`. Set `retention` longer
than the IdP keeps artifacts. The application supplies `send` and describes
the actual HTTP connection with `SoapChannel`. Use `.soap()` for mutual
authentication, integrity and confidentiality. Use `.signed_soap()` to sign
the request over a confidential channel. See the [resolution checks](../reference/conformance/artifact-resolution.md).

## Identify the account

Check `session.is_one_time_use()` before storing any assertion data. If it
returns `true`, [use the assertion immediately](../reference/conformance/metadata-and-replay.md#onetimeuse-application-duties).
Do not save the assertion or its contents for later use.

Use `session.name_id_value()` for display. It omits the format and qualifiers.
For a reusable assertion with a stable `NameID`, store the full identifier
and assertion issuer. Compare both on later logins to the same SP.

```rust
use saml_rs::{EntityId, NameId, SsoSession};

fn matches_account(session: &SsoSession, issuer: &EntityId, stored: &NameId) -> bool {
    session.issuer() == issuer
        && session.name_id().is_some_and(|id| id.strongly_matches(stored))
}
```

`strongly_matches` treats an omitted format as `unspecified` and checks all
three qualifiers, including `SPProvidedID`. For [Single Logout](single-logout.md),
use `matches_sp_session` to check session indexes too.

If the subject contains only confirmations, `session.name_id()` returns `None`.
Use [configured attributes](#map-attribute-names-to-your-fields) to identify
the user. Without a `logout_subject()`, the session cannot start Single Logout
and no `OutstandingLogout` applies.

### Read session indexes and authentication classes

`session.session_indexes()` borrows every index in document order. It skips
statements without an index and keeps duplicates. To see which class the IdP
reported for each index, read both values from the same statement.

```rust
# fn inspect(session: &saml_rs::SsoSession) {
for statement in session.authn_statements() {
	let index = statement.session_index();
	let class_uri = statement.authn_context_class_uri();
}
# }
```

A statement can have a declaration without a class. In that case,
`authn_context_class_uri()` returns `None`.

### Verify scoped identifiers

Before account lookup, pass the SAML attribute names and the issuer's policy
to `session.check_attribute_scopes()`. Across all formats, each value must
be text of the form `value@scope` with a scope the issuer may assert.
The check does not require the attributes to be present. To inspect individual failures, use
`session.scoped_attribute_violations()` and discard or reject each reported
value. Check literal scopes case-sensitively before you normalize identifiers.

- For local configuration, use `AttributeScopePolicy::Explicit` with the issuer and allowed scopes.
- For federation metadata, pin the registration authority's certificate independently of the IdP. Import the descriptor with `MetadataTrustPolicy::RequireRegistrationAuthoritySignature` and pass it to `AttributeScopePolicy::RegistrationAuthority`.

To validate the full identifier syntax, call `session.subject_id()?` or
`session.pairwise_id()?` for the configured kind. Both return `None` for
an absent attribute and `SamlError::ProtocolProfile`
for malformed values. Compare identifiers without regard to case and include
the issuer in the [account key](#store-subject-and-pairwise-identifiers).
See [scoped attributes](../reference/conformance/web-browser-sso-acceptance.md#scoped-attributes).

## Map attribute names to your fields

Configure each field by issuer, `Name`, and `NameFormat`. For example, one IdP
might send email as `urn:oid:0.9.2342.19200300.100.1.3` with the URI format.
Another might use `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`
or `email`.

For an issuer that uses the X.500/LDAP profile, select the expected syntax
from your directory schema. Generic `text_values()` returns the Base64 text
of a photo. Use `ldap_binary_values()` for the bytes.

```rust
# use saml_rs::{AttributeNameFormat, SsoSession};
# fn read_directory(session: &SsoSession) -> Result<(), Box<dyn std::error::Error>> {
let fields = session.attributes().in_format(&AttributeNameFormat::Uri);
if let Some(given) = fields.get("urn:oid:2.5.4.42")? {
    let names = given.ldap_text_values()?;
}
if let Some(photo) = fields.get("urn:oid:0.9.2342.19200300.100.1.60")? {
    let images = photo.ldap_binary_values()?;
}
# Ok(()) }
```

Both readers check the marker on every occurrence and the type of each
value. The application validates directory syntax and applies its matching
rules. To issue the values again, use the LDAP constructors. Passing a
received attribute directly to the writer uses generic SAML encoding.

For an issuer that uses Shibboleth's `inetOrgPerson` rules, call
`attribute.inet_org_person_name()` on each received attribute. For example,
the mail OID with the URI format returns `Some("mail")`. An unknown name or
any other format returns `None`. The SP groups repeated pairs and keeps all
their values. If you also configure aliases, reject ambiguous matches before
you use a field for account lookup.

```rust
# use saml_rs::{AttributeNameFormat, EntityId, SsoSession};
# fn read_fields(session: SsoSession) -> Result<(), Box<dyn std::error::Error>> {
# fn load_attribute_names(issuer: &EntityId) -> Result<IdpAttributeNames, Box<dyn std::error::Error>> {
#     unimplemented!()
# }
struct AttributeName {
    name: String,
    name_format: AttributeNameFormat,
}

struct IdpAttributeNames {
    email: AttributeName,
    groups: Option<AttributeName>,
}

let names = load_attribute_names(session.issuer())?;
let email = session.attributes()
    .in_format(&names.email.name_format)
    .require_text(&names.email.name)?;
if email.is_empty() {
    return Err("the identity provider sent an empty email address".into());
}
let groups = match names.groups {
    Some(groups) => session.attributes().text_values(&groups.name, &groups.name_format)?,
    None => None,
};
# Ok(()) }
```

Reject a login if a required field is missing. Ignore unconfigured names.
The configured names above can use different formats. When the IdP sends
both fields in the same format, select it once. Here mail is optional.

```rust
# use saml_rs::{AttributeNameFormat, SamlError, SsoSession};
# fn read_optional_fields(session: &SsoSession) -> Result<(), SamlError> {
let fields = session.attributes().in_format(&AttributeNameFormat::Basic);
let mail = fields.single_text("mail")?;
let groups = fields.text_values("groups")?;
# Ok(()) }
```

Each lookup on `fields` takes the exact SAML name and rejects duplicate
matches. For required mail, use `fields.require_text("mail")?` and check
for an empty string as above.

| Field | Method on `fields` | Checks |
| --- | --- | --- |
| Email | `require_text` | Requires one text value. Check for an empty string separately. |
| Optional text | `single_text` | Requires one text value if present. |
| Groups | `text_values` | Rejects any non-text value. Returns `None` for a missing attribute and `Some(vec![])` for zero values. |
| Other content | `get` | Matches an omitted format as `AttributeNameFormat::Unspecified`. Check each value's variant. |

`AttributeValue` distinguishes `Text`, `Null` for `xsi:nil`, a nested `NameId`,
and `Structured` XML. For a nested identifier, use `AttributeValue::name_id()`
and compare the issuer and full [identifier](../reference/conformance/identifiers.md).

Use `attribute.values_with_types()` to keep each value with its declared
`xsi:type` when filtering. Use the type only as a decoding hint. Never
authorize access based on it.

To inspect every match across formats, iterate over `attributes.by_name(name)`.
For account lookup, always select the format. Both `by_name` and `first_value`
ignore it. Use `by_friendly_name` only for display because labels can repeat.

## Cap the application session

Use the earlier of your local deadline and the IdP's earliest
`SessionNotOnOrAfter`. The latter excludes clock skew. If the IdP omits it,
keep your local deadline.

```rust
# fn expiry(session: saml_rs::SsoSession, local_deadline: std::time::SystemTime) {
let expires_at = match session.session_not_on_or_after() {
	Some(bound) => local_deadline.min(bound),
	None => local_deadline,
};
# }
```

At or after `expires_at`, require a new login, even if you have yet to create
the session. `session.not_on_or_after()` applies to the assertion's conditions.

## Replay

Use `ReplayPolicy::RequireCache` for POST and for SimpleSign without
`Signature`. Reuse the cache across requests. If several nodes accept logins,
share a store that records each identifier atomically. A duplicate, missing
cache, or storage failure [blocks login](../reference/conformance/metadata-and-replay.md).

## Signatures

The builder uses `SpValidationPolicy::default()`. Set an individual field
to require an assertion signature or select the RSA-SHA2 signature profile.
See [Validation](validation-preset.md).

`finish_sso` records embedded XML signature evidence on `verified_xml_signatures()`. `binding_signature_algorithm_uri()` is only the `SigAlg` of an HTTP-POST-SimpleSign signature, which travels next to the message instead of inside the XML.

The [Axum account example](https://github.com/salasebas/saml-rs/tree/main/examples/axum-sp#require-a-prelinked-account) resolves a verified login against prelinked accounts before issuing a session. It checks the tenant and issuer separately from `NameId::strongly_matches` and keeps the local account ID separate from the logout subject.

## Check account links before you replace Shibboleth SP

For each issuer and SP, test two returning users with similar identifiers.

1. Compare the account selected by a fresh `SsoSession` with the old account. Check the issuer separately.
2. Compare `session.name_id()` with its saved identifier.
3. Look up [`eduPersonTargetedID`](identity-provider-sso.md#send-edupersontargetedid) by OID and format. Require one value and compare `AttributeValue::name_id()` with its own saved identifier.
4. If the sources select different accounts, stop the migration for that user.

[Shibboleth SP 3.6.1's decoder](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/NameIDAttributeDecoder.cpp#L201-L211) can fill absent qualifiers with the asserting and relying parties. Its shipped map uses `NameQualifier!SPNameQualifier!value` for both sources. Check your deployed formatter and filters before you reproduce that key. Keep the original fields for comparison.

Rust equality on `NameId` compares stored fields. `strongly_matches` collapses XML whitespace in the format URI and treats an omitted format as `unspecified`. It compares the value and all three qualifier fields exactly. It neither fills absent qualifiers nor checks the issuer.

```rust
use saml_rs::{NameId, NameIdFormat};

let omitted = NameId::new("A7");
let explicit = NameId::new("A7").with_format(NameIdFormat::Unspecified);
assert_ne!(omitted, explicit);
assert!(omitted.strongly_matches(&explicit));
assert!(!omitted.strongly_matches(&explicit.with_name_qualifier("https://idp.example")));
```

### Store subject and pairwise identifiers

If you migrate to a [subject identifier attribute](../reference/conformance/identifiers.md#subject-identifier-attributes), link it to the existing account while you can still verify the old identifier. Select the required kind in the issuer's configuration. Reject a missing required value. Never switch kinds because one is absent.

This example requires both during a parallel run. Supply the configured issuer and its allowed scopes. Check the original spelling before you fold ASCII case for storage.

```rust
use saml_rs::constants::attribute_name::{PAIRWISE_ID, SUBJECT_ID};
use saml_rs::{AttributeScopePolicy, EntityId, PairwiseId, SsoSession, SubjectId};

fn account_keys(
	session: &SsoSession,
	issuer: &EntityId,
	scopes: &[&str],
) -> Result<(String, String), Box<dyn std::error::Error>> {
	let policy = AttributeScopePolicy::Explicit { issuer, scopes };
	session.check_attribute_scopes(&[SUBJECT_ID, PAIRWISE_ID], policy)?;
	let subject: SubjectId = session.subject_id()?.ok_or("missing subject-id")?;
	let pairwise: PairwiseId = session.pairwise_id()?.ok_or("missing pairwise-id")?;
	Ok((subject.as_str().to_ascii_lowercase(), pairwise.as_str().to_ascii_lowercase()))
}
```

1. Require a unique combination of exact issuer, identifier kind, and lowercase value. Include the SP for `pairwise-id` in a shared database.
2. Keep the original spelling separately. Never lowercase a persistent `NameID`.
3. Group rows by the new key before import. For example, `A7@example.org` and `a7@example.org` collide for the same issuer, kind, and SP.
4. If a key selects different accounts, block the import and verify ownership. Check each new link in a transaction.

### Translate Shibboleth attribute-map.xml rules

For each trusted issuer, copy the SAML `name` and `nameFormat` into the [field mapping](#map-attribute-names-to-your-fields). Use the local `id` and aliases to find the application field. Reproduce any decoder and filter rules before using the values. A local `id` or a `FriendlyName` alone cannot identify the incoming attribute.

When [loading the map](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/resolver/impl/XMLAttributeExtractor.cpp#L328-L347), Shibboleth treats the legacy `nameFormat="urn:mace:shibboleth:1.0:attributeNamespace:uri"` as an omitted rule format. Translate that rule as a URI rule, including its fallback. This alias applies only to the configuration.

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/resolver/impl/XMLAttributeExtractor.cpp#L516-L543) selects a rule for each incoming SAML 2.0 attribute. Translate the rules for the same exact `Name` as follows.

| Incoming `NameFormat` | Shibboleth rule | Format for `get_by_name_and_format` |
| --- | --- | --- |
| URI | Omitted or URI | `AttributeNameFormat::Uri` |
| Omitted or unspecified | Explicit unspecified first. Only if that rule is absent, use the omitted or URI rule. | `AttributeNameFormat::Unspecified` |
| Basic | Basic only | `AttributeNameFormat::Basic` |
| Custom URI | Same custom URI only | `AttributeNameFormat::Custom(uri)` |

For example, if the map has only a rule for the mail OID with no format, configure both `Uri` and `Unspecified` for that issuer to preserve the fallback. If an explicit unspecified rule maps to another field, route that input there instead. A failed decoder does not trigger the fallback. `get_by_name_and_format` returns the first matching attribute. For a single-valued field, use `single_text` and reject ambiguous mappings across formats before account lookup.

## Troubleshoot startup failures

Show a generic error in the browser. Log only the setting name and a fixed
hint for operators. Omit URLs, identifiers, credentials, and SAML messages.

### The ACS URL is relative

Use the full public URL registered with the IdP. Both `parse` and
`EndpointUrl::try_new` require an absolute HTTP or HTTPS URL.

```rust
use saml_rs::{EndpointUrl, SamlError};

assert!(matches!("/acs".parse::<EndpointUrl>(), Err(SamlError::Invalid(_))));
let acs: EndpointUrl = "https://sp.example.com/acs".parse()?;
# Ok::<(), SamlError>(())
```

### The SP lacks a signing key

With the default signature algorithm, signing every request requires the SP's certificate
and private key. Without a crypto provider, the builder returns
`SamlError::Unsupported` before it checks the key.

```rust
use saml_rs::{AuthnRequestSigningPolicy, SamlError, ServiceProvider, SpValidationPolicy};

let mut policy = SpValidationPolicy::default();
policy.authn_request_signing = AuthnRequestSigningPolicy::Sign;
let result = ServiceProvider::builder("https://sp.example.com/metadata")
	.acs_post("https://sp.example.com/acs")
	.validation(policy)
	.build();
assert!(matches!(result, Err(SamlError::MissingKey(_))));
```

Load the pair from your secret store and add
`.credentials(Credentials::signing(certificate, private_key))` before `.build()`.

## Troubleshoot a Redirect destination mismatch with Shibboleth

Compare the destination and recipient URLs in the IdP log. `provider.login().redirect()` uses
the full `SingleSignOnService` URL for `Destination`, including any query
parameters before `SAMLRequest`.

Shibboleth IdP 5.3.0 on Tomcat 11.0.30 returned HTTP 400 before signature
verification for `/idp/profile/SAML2/Redirect/SSO?binding=redirect`.
The same path without the query passed signature verification.

1. If routing depends on the query, arrange a distinct path for the service and tenant.
2. Ask the IdP operator to publish the URL without the query.
3. Refresh trusted metadata and start a new login. Keep destination validation enabled and send the [Redirect URL](../reference/conformance/browser-bindings.md#redirect-endpoint-query-policies) unchanged.

## Next

Follow [Run the example](../tutorial/run-the-sso-example.md) to run both sides from a checkout.

The same calls are in the [crate-root SSO example](https://github.com/salasebas/saml-rs/blob/main/src/lib.rs). Run `cargo doc -p saml-rs --open` from the repository root to read the API reference for `main`.

Issue the response with [Identity provider](identity-provider-sso.md). End the session with [Single Logout](single-logout.md).

## Choose an identity provider

For a local chooser, iterate over `peers.unexpired_idp_descriptors(now)`.
Apply your tenant's allowlist to each result before displaying it.
The iterator includes IdPs without a deadline. If your federation requires
a root deadline, use `let peers = peers.require_root_valid_until(now, max_validity)?;`
at import. Use `peers.idp_descriptors()` to inspect expired entries too.

Verify remote metadata at import and refresh MDQ records separately.
The list reflects the time you supplied. Check the selection against your
policy at login. The SP checks metadata expiry again when it starts login.

The [discovery example](https://github.com/salasebas/saml-rs/blob/main/examples/discovery.rs)
pins two providers in a local XML file. It uses `MetadataTrustPolicy::Unverified`
because the file ships with the application. Verify remote metadata before use.
Limit the aggregate to providers allowed for the current tenant.

Run the login step with and without a history cookie. Both runs print the
external chooser URL. Only the second suggests the east provider.

```sh
cargo run --example discovery
SAML_IDP=dXJuOmlkcDplYXN0 cargo run --example discovery
```

Pass all raw `_saml_idp` values to `sp.suggested_idp_from_cookie(values, &peers)`.
If your framework collapses duplicates, skip the suggestion. Any sibling host
can influence this cookie. Always ask the user to choose. A suggestion grants
no tenant access and says nothing about an active session.

Bind the dedicated GET callback at `/selected` to a pending discovery in the
browser session. Pass its raw query to `sp.discovered_idp`. Simulate a choice
and a cancellation with these commands.

```sh
cargo run --example discovery -- 'entityID=urn%3Aidp%3Awest'
cargo run --example discovery -- ''
```

The first prints the west provider's POST endpoint. The second offers a
link to choose again, as does an invalid selection. Wait for the user to
follow the link to avoid a redirect loop. Continue with the [login steps](#calls)
only after a valid selection.
