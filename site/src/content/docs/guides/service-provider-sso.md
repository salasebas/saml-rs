---
title: "Service provider"
description: "Accept a browser login. You already have an identity provider, an assertion consumer URL, and a signing credential."
---

Accept a browser login. You already have an identity provider, an assertion consumer URL, and a signing credential.

## Calls

1. Configure a single HTTP-POST assertion consumer service (ACS).
2. Verify the IdP metadata with a certificate you trust independently of the metadata.
3. Store `started.pending` with the browser session and send `started.outbound` to the browser.
4. On return, load the pending request and pass every form field, including duplicates, to `post`.

```rust
# use saml_rs::{
#     CertificatePem, Credentials, FormField, IdpDescriptor, NameId, PendingAuthnRequest,
#     PendingAuthnRequestSnapshot, ReplayCache, SamlError, ServiceProvider,
# };
# fn store_with_session(snapshot: PendingAuthnRequestSnapshot) {}
# fn send_to_browser<Message>(outbound: saml_rs::Outbound<Message>) {}
# fn load_snapshot() -> PendingAuthnRequestSnapshot { unimplemented!() }
# fn sign_in(
#     credentials: Credentials,
#     idp_metadata_xml: &str,
#     metadata_signing_cert: CertificatePem,
#     mut replay_cache: impl ReplayCache,
#     form_fields: Vec<FormField>,
# ) -> Result<(), SamlError> {
let sp = ServiceProvider::builder("https://sp.example.com/metadata")
	.acs_post("https://sp.example.com/acs")
	.credentials(credentials)
	.build()?;

let idp = IdpDescriptor::from_signed_metadata(
	"https://idp.example.com/metadata",
	idp_metadata_xml,
	&[metadata_signing_cert],
)?;

let provider = sp.identity_provider(&idp);
let started = provider.login().post()?;
store_with_session(started.pending.snapshot());
send_to_browser(started.outbound);

let pending = PendingAuthnRequest::from_snapshot(load_snapshot())?;
let session = provider.finish_login(&pending).post(form_fields, &mut replay_cache)?;

let name_id = session.name_id().map(NameId::value);
# Ok(()) }
```

By default, the SP prefers HTTPS and accepts HTTP if the IdP has no HTTPS login URL for the chosen binding. To require HTTPS, use `provider.login().require_https().post()?`.

`finish_login` uses the SP clock, the default clock skew, and the ACS in the pending request. Reuse the replay cache across requests.

To set the receiving URL or supply a different `SamlValidationContext`, call [`finish_sso`](#receive-post-and-simplesign-forms).

On a route configured for IdP-initiated login, use
`provider.accept_unsolicited_login().post(form_fields, cache)?`.
If a pending request is missing or expired on the SP-initiated route, stop
the login. Never retry a failed response as an unsolicited login.

With the `serde` feature, the snapshot serializes to JSON for your session store. The SP trusts the snapshot to name the request the response answers, so keep it on the server, or authenticate it when the browser carries it. The stored format is in [Cargo features](../reference/features.md#serialize-pending-snapshots-with-serde).

On this POST-only route, if you use RelayState to find the pending login, build `let input = Inbound::post(form_fields);` first. Read `input.unverified_relay_state()?` and check the key against the pending-login cookie before you remove the record. Pass the same `input` to `finish_sso`. Never use the key as an identity or return URL.

`session.name_id()` is `None` when the assertion `Subject` has only confirmations. Identify the principal from its attributes then. Such a session has no `logout_subject()`, so it cannot start Single Logout, and an `OutstandingLogout` does not apply to it.

If your identity provider assigns a stable `NameID` to each account, store the full identifier and the assertion issuer. Within the same service provider, compare both on later logins:

```rust
use saml_rs::{EntityId, NameId, SsoSession};

fn matches_account(session: &SsoSession, issuer: &EntityId, stored: &NameId) -> bool {
    session.issuer() == issuer
        && session.name_id().is_some_and(|id| id.strongly_matches(stored))
}
```

`NameId::strongly_matches` treats an omitted `Format` as `unspecified`. Unlike OpenSAML Java's two-argument `areNameIDsEquivalent`, it also compares `SPProvidedID`. If you migrate stored account keys, check that they preserve all three qualifiers. For [Single Logout](single-logout.md), use `matches_sp_session` to include the session indexes.

To sign in again as a known account, use `provider.login().require_subject(stored.clone()).post()?` with the stable `NameId` you stored for that IdP. The request carries the identifier in plaintext and omits `NameIDPolicy`. Use this only with an IdP that accepts a requested `Subject`. HTTP-Redirect exposes the identifier in the URL. If the user switches accounts or the assertion lacks the identifier, finishing login returns `SamlError::ProtocolProfile`. Keep the [pending snapshot](../reference/features.md#serialize-pending-snapshots-with-serde) in trusted storage.

Without a requested subject or a configured NameID format, `start_sso` requests none, and the identity provider chooses the format of `session.name_id()`. When your account mapping needs one format, set it with `SpConfigBuilder::name_id_format`, such as `NameIdFormat::Persistent`. When `NameIDPolicy` requests the persistent format, the identity provider must issue a persistent identifier or refuse the login.

For saml2int, use `StartSso::redirect().omit_name_id_policy()` as SDP-SP04 recommends. The identity provider can then choose a different format for this login, even if you advertise a format in metadata. You cannot combine it with `StartSso::sp_name_qualifier`. If you send `NameIDPolicy`, leave the format unset and keep the default `NameIdCreationPolicy::AllowCreate` so the policy carries `AllowCreate="true"` without `Format`. See the [SSO generation duties](../reference/conformance/web-browser-sso-generation.md#application-duties).

`session.attributes()` holds the attributes of the assertion. SAML identifies an attribute by its `Name` and `NameFormat` together. `get_by_name_and_format(name, &format)` finds the attribute with both, and reads a missing `NameFormat` as `AttributeNameFormat::Unspecified`. `first_value("mail")` returns the first value of the first attribute named `mail`, whatever its format, and `AttributeValue::as_str` returns its text. A value is `AttributeValue::Text`, `AttributeValue::Null` for an `xsi:nil` value, `AttributeValue::NameId` for a `NameID` such as an `eduPersonTargetedID`, or `AttributeValue::Structured` with the XML of other element content. Match the variant before you use a value as an account key. For a `NameId` value, which `AttributeValue::name_id()` also returns, compare the whole `NameId`, qualifiers included, and key the account on `session.issuer()` with it. `Attribute::name_format()` is the attribute's `AttributeNameFormat`, and is `None` when the identity provider sent no `NameFormat`. `Attribute::friendly_name()` is its `FriendlyName`, and `get_by_friendly_name("mail")` finds the first attribute with that label. The identity provider chooses the label, and two attributes can share it, so use the label for display only. A persistent or transient name identifier is reported as it was sent. The rules are in [SAML-defined identifiers](../reference/conformance/identifiers.md).

`session.subject_id()` and `session.pairwise_id()` return the `subject-id` and `pairwise-id` attributes as a `SubjectId` and a `PairwiseId`. Each returns `None` when the assertion does not have the attribute, and `SamlError::ProtocolProfile` when the value is malformed. Two identifiers that differ only in case are equal. Another identity provider can send the same `pairwise-id` value for another subject, so key an account on the issuer together with the value.

Before you use an identifier, call `session.scoped_attribute_violations()` with the attribute's SAML name and an issuer-specific policy. With local configuration, pass `AttributeScopePolicy::Explicit` with the configured issuer and allowed scopes. For federation metadata, import the descriptor with `MetadataTrustPolicy::RequireRegistrationAuthoritySignature` and pass it in `AttributeScopePolicy::RegistrationAuthority`. Pin the trusted authority's certificate independently of the IdP. The policy compares literal scopes case-sensitively and reports each value to discard or reject before account lookup. See [scoped attributes](../reference/conformance/web-browser-sso-acceptance.md#scoped-attributes).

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

Add `.force_authentication()` to ask for a fresh login or `.passive()` to
prevent a login prompt. With both, the IdP must authenticate the user
again without a prompt or refuse the login. To enforce an age limit, check
`authn_instant()` on the accepted authentication statements.
Use `.relay_state(state)` to send a `RelayState`.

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

Use `.attribute_consuming_service_index(index)` to select the set of
attributes you want. Publish the mapping with
`SpConfigBuilder::attribute_consuming_service` in the metadata the IdP trusts.

If the IdP chooses the registered endpoint, call `.omit_acs_url()` to send
only `ProtocolBinding`. The `.acs_index(index)` option takes precedence.
The pending request keeps the local default for the binding. If the IdP uses
another endpoint,
call `ServiceProvider::finish_sso` with the receiving handler's URL in
`SamlValidationContext::with_recipient_endpoint`.

Use `.acs_index(index)` to select the response endpoint. This SP keeps
its POST endpoint and adds a SimpleSign endpoint at index 7.

```rust
# use saml_rs::{AcsEndpoint, Credentials, IdpDescriptor, SamlError, ServiceProvider};
# fn indexed(idp: &IdpDescriptor, credentials: Credentials) -> Result<(), SamlError> {
let config = ServiceProvider::builder("https://sp.example.com/metadata")
	.acs_post("https://sp.example.com/acs")
	.credentials(credentials)
	.into_config_builder()?
	.acs_endpoint(AcsEndpoint::simple_sign("https://sp.example.com/acs/simple")?.with_index(7))
	.build()?;
let sp = ServiceProvider::new(config);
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
# use saml_rs::{EndpointUrl, FormField, IdpDescriptor, Inbound, PendingAuthnRequest, SamlError, SamlValidationContext, ServiceProvider, SsoResponseBinding};
# fn shared(sp: &ServiceProvider, idp: &IdpDescriptor, pending: &PendingAuthnRequest, fields: Vec<FormField>, validation: SamlValidationContext<'_>, public_acs: EndpointUrl) -> Result<(), SamlError> {
let input = if pending.acs().binding() == SsoResponseBinding::SimpleSign
    || fields.iter().any(|field| field.name() == "Signature")
{
    Inbound::simple_sign(fields)
} else {
    Inbound::post(fields)
};
let session = sp.finish_sso(idp, pending, input, validation.with_recipient_endpoint(public_acs))?;
# Ok(()) }
```

Set `public_acs` to the public URL of the receiving route from trusted
configuration. It must be a published ACS for the pending binding. Without
that override, `finish_sso` uses the pending ACS location.

On the dedicated route at index 7, always select SimpleSign.

```rust
# use saml_rs::{EndpointUrl, FormField, IdpDescriptor, Inbound, PendingAuthnRequest, SamlError, SamlValidationContext, ServiceProvider};
# fn dedicated(sp: &ServiceProvider, idp: &IdpDescriptor, pending: &PendingAuthnRequest, fields: Vec<FormField>, validation: SamlValidationContext<'_>) -> Result<(), SamlError> {
let acs = EndpointUrl::try_new("https://sp.example.com/acs/simple")?;
let input = Inbound::simple_sign(fields);
let session = sp.finish_sso(idp, pending, input, validation.with_recipient_endpoint(acs))?;
# Ok(()) }
```

Without `Signature`, the library applies POST signature rules and still
checks the SimpleSign destination. Use `ReplayPolicy::RequireCache` for
both routes. A binding mismatch returns `SamlError::UnsupportedBinding`.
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

## Check account links before you replace Shibboleth SP

For a returning user, compare the old application's account key with the account that a fresh, accepted `SsoSession` selects. Check the assertion issuer separately. Repeat the check for each issuer and SP, including two users with similar identifiers.

Inspect `session.name_id()` and the nested `NameID` in [`eduPersonTargetedID`](identity-provider-sso.md#send-edupersontargetedid) separately. Match the latter by its OID and configured format, require one value, and read it with `AttributeValue::name_id()`. Compare each with its own saved identifier. If the two sources point to different accounts, stop the migration for that user.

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
	let violations = session.scoped_attribute_violations(&[SUBJECT_ID, PAIRWISE_ID], policy)?;
	if !violations.is_empty() {
		return Err("unauthorized or malformed scope".into());
	}
	let subject: SubjectId = session.subject_id()?.ok_or("missing subject-id")?;
	let pairwise: PairwiseId = session.pairwise_id()?.ok_or("missing pairwise-id")?;
	Ok((subject.as_str().to_ascii_lowercase(), pairwise.as_str().to_ascii_lowercase()))
}
```

Store each result under a unique constraint on the exact issuer, identifier kind, and folded value. Include the relying party for `pairwise-id` if several SPs share a database. Keep the original spelling separately. Before import, group existing rows by the new key. For example, `A7@example.org` and `a7@example.org` collide within one kind and issuer at one SP. If a key maps to different accounts, block the import and verify ownership. Enforce the same check in a transaction on each new link. Never fold a persistent `NameID` this way.

## Troubleshoot a Redirect destination mismatch with Shibboleth

If Shibboleth logs that the intended destination did not match the recipient endpoint, compare the two URLs in the IdP log. For HTTP-Redirect, `start_sso` copies the full `SingleSignOnService` location into `Destination` and keeps any existing query parameters before `SAMLRequest`.

In a signed request to Shibboleth IdP 5.3.0 on Tomcat 11.0.30, the IdP compared `/idp/profile/SAML2/Redirect/SSO?binding=redirect` with the same URL without the query. It returned HTTP 400 before checking the signature. With `/idp/profile/SAML2/Redirect/SSO` in metadata, the IdP verified the signature and continued the login flow.

If the path alone selects the correct service and tenant, ask the IdP operator to publish that URL, refresh your trusted metadata and start a new request. If routing depends on a query parameter, arrange a distinct path with the operator first. Keep destination validation enabled and send the [Redirect URL](../reference/conformance/browser-bindings.md#redirect-endpoint-query-policies) unchanged.

## Map attribute names to your fields

Identity providers name the same attribute differently. One sends the email address as `urn:oid:0.9.2342.19200300.100.1.3` with the `uri` format. Another sends the claim URI `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, or the plain name `email`. Store the `Name` and `NameFormat` of each field with the configuration of each identity provider, and read the field by that pair.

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
    .single_text(&names.email.name, &names.email.name_format)?
    .filter(|value| !value.is_empty())
    .ok_or("the identity provider sent no email address")?;
let groups = match names.groups {
    Some(groups) => session.attributes().text_values(&groups.name, &groups.name_format)?,
    None => None,
};
# Ok(()) }
```

`load_attribute_names` reads the mapping for this issuer. `single_text` returns
`None` for a missing attribute and rejects ambiguous or non-text values.
The example also rejects an empty email address. For groups, `text_values`
returns `None` for a missing attribute and `Some(vec![])` for an attribute
without values. It rejects the whole list if any value is not text.

Read only the attributes you configured. Do not copy an attribute with another `Name` into your fields, because the identity provider chooses that name. When a field your application needs is missing, refuse the login. The other attributes stay in `session.attributes()`.

### Translate Shibboleth attribute-map.xml rules

For each trusted issuer, copy the SAML `name` and `nameFormat` into the mapping above. Use the local `id` and aliases to find the application field. Reproduce any decoder and filter rules before using the values. A local `id` or a `FriendlyName` alone cannot identify the incoming attribute.

When [loading the map](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/resolver/impl/XMLAttributeExtractor.cpp#L328-L347), Shibboleth treats the legacy `nameFormat="urn:mace:shibboleth:1.0:attributeNamespace:uri"` as an omitted rule format. Translate that rule as a URI rule, including its fallback. This alias applies only to the configuration.

[Shibboleth SP 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/shibsp/attribute/resolver/impl/XMLAttributeExtractor.cpp#L516-L543) selects a rule for each incoming SAML 2.0 attribute. Translate the rules for the same exact `Name` as follows.

| Incoming `NameFormat` | Shibboleth rule | Format for `get_by_name_and_format` |
| --- | --- | --- |
| URI | Omitted or URI | `AttributeNameFormat::Uri` |
| Omitted or unspecified | Explicit unspecified first. Only if that rule is absent, use the omitted or URI rule. | `AttributeNameFormat::Unspecified` |
| Basic | Basic only | `AttributeNameFormat::Basic` |
| Custom URI | Same custom URI only | `AttributeNameFormat::Custom(uri)` |

For example, if the map has only a rule for the mail OID with no format, configure both `Uri` and `Unspecified` for that issuer to preserve the fallback. If an explicit unspecified rule maps to another field, route that input there instead. A failed decoder does not trigger the fallback. `get_by_name_and_format` returns the first matching attribute. For a single-valued field, use `single_text` and reject ambiguous mappings across formats before account lookup.

## Cap the application session

After SSO succeeds, set your local session's expiry to the earlier of your application's deadline and the deadline from `session.session_not_on_or_after()`. The method returns the earliest `SessionNotOnOrAfter` in the consumed assertion as a `SystemTime`, before validation clock skew. If the identity provider sent no deadline, use your application's deadline.

```rust
# fn expiry(session: saml_rs::SsoSession, local_deadline: std::time::SystemTime) {
let expires_at = match session.session_not_on_or_after() {
	Some(bound) => local_deadline.min(bound),
	None => local_deadline,
};
# }
```

`local_deadline` is a `SystemTime`. End the local session at `expires_at`, and require a new login after it. If `expires_at` has already passed, require a new login before you create a local session. Use `session.not_on_or_after()` for the assertion's `Conditions@NotOnOrAfter`.

## Replay

HTTP-POST SSO, and an HTTP-POST-SimpleSign response without `Signature`, require `ReplayPolicy::RequireCache`. Reuse the cache across requests. If several nodes accept logins, use shared storage that atomically records each identifier. A duplicate, a missing cache, or a storage failure prevents acceptance. The rules are in [Metadata and replay](../reference/conformance/metadata-and-replay.md).

A new validation context allows five minutes of clock skew. Pass `ClockSkew::strict()` for zero skew.

## Signatures

The builder uses `SpValidationPolicy::default()`. Set an individual field
to require an assertion signature or select the RSA-SHA2 signature profile.
See [Validation](validation-preset.md).

`finish_sso` records embedded XML signature evidence on `verified_xml_signatures()`. `binding_signature_algorithm_uri()` is only the `SigAlg` of an HTTP-POST-SimpleSign signature, which travels next to the message instead of inside the XML.

## Next

Follow [Run the example](../tutorial/run-the-sso-example.md) to run both sides from a checkout.

The same calls are in the [crate-root SSO example](https://github.com/salasebas/saml-rs/blob/main/src/lib.rs). Run `cargo doc -p saml-rs --open` from the repository root to read the API reference for `main`.

Issue the response with [Identity provider](identity-provider-sso.md). End the session with [Single Logout](single-logout.md).
