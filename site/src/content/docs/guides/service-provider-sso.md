---
title: "Service provider"
description: "Accept a browser login. You already have an identity provider, an assertion consumer URL, and a signing credential."
---

Accept a browser login. You already have an identity provider, an assertion consumer URL, and a signing credential.

Keep the `Pending<_>` value with the browser session until the person returns.

## Calls

1. Build `SpConfig` and pass it to `ServiceProvider::new`.
2. Import the identity provider metadata, pinned to the certificate you trust.
3. Call `start_sso`. Store `started.pending`, and send `started.outbound` to the browser.
4. When the browser posts back, load that pending value and call `finish_sso`.

```rust
# use std::time::SystemTime;
# use saml_rs::{
#     AcsEndpoint, CertificatePem, Credentials, EntityId, FormField, IdpDescriptor, Inbound,
#     MetadataTrustPolicy, NameId, PendingAuthnRequest, PendingAuthnRequestSnapshot, ReplayCache,
#     ReplayPolicy, SamlError, SamlValidationContext, ServiceProvider, SpConfig, StartSso,
# };
# fn store_with_session(snapshot: PendingAuthnRequestSnapshot) {}
# fn send_to_browser<Message>(outbound: saml_rs::Outbound<Message>) {}
# fn load_snapshot() -> PendingAuthnRequestSnapshot { unimplemented!() }
# fn sign_in(
#     credentials: Credentials,
#     idp_metadata_xml: &str,
#     metadata_signing_cert: CertificatePem,
#     now: SystemTime,
#     mut replay_cache: impl ReplayCache,
#     form_fields: Vec<FormField>,
# ) -> Result<(), SamlError> {
let sp = ServiceProvider::new(
    SpConfig::builder(
        EntityId::try_new("https://sp.example.com/metadata")?,
        AcsEndpoint::post("https://sp.example.com/acs")?,
    )
    .credentials(credentials)
    .build()?,
);

let idp = IdpDescriptor::from_metadata_xml(
    EntityId::try_new("https://idp.example.com/metadata")?,
    idp_metadata_xml,
    MetadataTrustPolicy::RequireSignature {
        trusted_certificates: &[metadata_signing_cert],
    },
)?;

let started = sp.start_sso(&idp, StartSso::post())?;
store_with_session(started.pending.snapshot());
send_to_browser(started.outbound);

let validation = SamlValidationContext::new(
    now,
    ReplayPolicy::RequireCache(&mut replay_cache),
);
let pending = PendingAuthnRequest::from_snapshot(load_snapshot())?;
let session = sp.finish_sso(
    &idp,
    &pending,
    Inbound::post(form_fields),
    validation,
)?;

let name_id = session.name_id().map(NameId::value);
# Ok(()) }
```

`credentials`, `idp_metadata_xml`, `metadata_signing_cert`, `now`, `replay_cache`, and `form_fields` come from your application. The block omits `use` and `fn main`. It is the shape of the calls, not a file that compiles alone. `session` is an `SsoSession`.

With the `serde` feature, the snapshot serializes to JSON for your session store. `finish_sso` trusts the snapshot to name the request the response answers, so keep it on the server, or authenticate it when the browser carries it. The stored format is in [Cargo features](../reference/features.md#serialize-pending-snapshots-with-serde).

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

Without a configured NameID format, `start_sso` requests none, and the identity provider chooses the format of `session.name_id()`. When your account mapping needs one format, set it with `SpConfigBuilder::name_id_format`, such as `NameIdFormat::Persistent`. The identity provider must then issue that format or refuse the login.

For saml2int, leave the NameID format unset and keep the default `SpValidationPolicy::name_id_creation` value, `NameIdCreationPolicy::AllowCreate`. SDP-SP04 recommends omitting `NameIDPolicy`. Since `start_sso` always writes it, the element must carry `AllowCreate="true"` and no `Format`. Any configured format adds `Format` to the request. See the [SSO generation duties](../reference/conformance/web-browser-sso-generation.md#application-duties).

`session.attributes()` holds the attributes of the assertion. SAML identifies an attribute by its `Name` and `NameFormat` together. `get_by_name_and_format(name, &format)` finds the attribute with both, and reads a missing `NameFormat` as `AttributeNameFormat::Unspecified`. `first_value("mail")` returns the first value of the first attribute named `mail`, whatever its format, and `AttributeValue::as_str` returns its text. A value is `AttributeValue::Text`, `AttributeValue::Null` for an `xsi:nil` value, `AttributeValue::NameId` for a `NameID` such as an `eduPersonTargetedID`, or `AttributeValue::Structured` with the XML of other element content. Match the variant before you use a value as an account key. For a `NameId` value, which `AttributeValue::name_id()` also returns, compare the whole `NameId`, qualifiers included, and key the account on `session.issuer()` with it. `Attribute::name_format()` is the attribute's `AttributeNameFormat`, and is `None` when the identity provider sent no `NameFormat`. `Attribute::friendly_name()` is its `FriendlyName`, and `get_by_friendly_name("mail")` finds the first attribute with that label. The identity provider chooses the label, and two attributes can share it, so use the label for display only. A persistent or transient name identifier is reported as it was sent. The rules are in [SAML-defined identifiers](../reference/conformance/identifiers.md).

`session.subject_id()` and `session.pairwise_id()` return the `subject-id` and `pairwise-id` attributes as a `SubjectId` and a `PairwiseId`. Each returns `None` when the assertion does not have the attribute, and `SamlError::ProtocolProfile` when the value is malformed. Two identifiers that differ only in case are equal. Another identity provider can send the same `pairwise-id` value for another subject, so key an account on the issuer together with the value.

Before you use an identifier, call `session.scoped_attribute_violations()` with the attribute's SAML name and an issuer-specific policy. With local configuration, pass `AttributeScopePolicy::Explicit` with the configured issuer and allowed scopes. For federation metadata, import the descriptor with `MetadataTrustPolicy::RequireRegistrationAuthoritySignature` and pass it in `AttributeScopePolicy::RegistrationAuthority`. Pin the trusted authority's certificate independently of the IdP. The policy compares literal scopes case-sensitively and reports each value to discard or reject before account lookup. See [scoped attributes](../reference/conformance/web-browser-sso-acceptance.md#scoped-attributes).

## Choose the request binding and the response ACS

Match the request to a `SingleSignOnService` in the IdP metadata. The
[paired IdP](identity-provider-sso.md#calls) publishes HTTP-POST. Use
`StartSso::post()` there. Use `StartSso::simple_sign()` for HTTP-POST-SimpleSign.

For an IdP that publishes HTTP-Redirect, send the request by Redirect and
ask for HTTP-POST at your assertion consumer service (ACS). POST is the
default response binding even when the request uses Redirect.

```rust
# use saml_rs::{IdpDescriptor, SamlError, ServiceProvider, SsoResponseBinding, StartSso};
# fn start(sp: &ServiceProvider, idp: &IdpDescriptor) -> Result<(), SamlError> {
let options = StartSso::redirect().response_binding(SsoResponseBinding::Post);
let started = sp.start_sso(idp, options)?;
let location = started.outbound.redirect_url()?;
# Ok(()) }
```

[Store the pending request](../reference/features.md#serialize-pending-snapshots-with-serde)
before redirecting the browser to `location`. Send the URL unchanged with
the headers from `started.outbound.headers()`. Use `Inbound::post` on return
as in [Calls](#calls).

If your partner selects an ACS by index, publish the same index in the
metadata the IdP imports. This SP keeps POST at index 0 and requests a
dedicated SimpleSign endpoint at index 7.

```rust
# use saml_rs::{AcsEndpoint, Credentials, EntityId, IdpDescriptor, SamlError, ServiceProvider, SpConfig, StartSso};
# fn indexed(idp: &IdpDescriptor, credentials: Credentials) -> Result<(), SamlError> {
let config = SpConfig::builder(
    EntityId::try_new("https://sp.example.com/metadata")?,
    AcsEndpoint::post("https://sp.example.com/acs")?.with_index(0),
)
.acs_endpoint(AcsEndpoint::simple_sign("https://sp.example.com/acs/simple")?.with_index(7))
.credentials(credentials)
.build()?;
let sp = ServiceProvider::new(config);
let started = sp.start_sso(idp, StartSso::redirect().acs_index(7))?;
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

## Troubleshoot a Redirect destination mismatch with Shibboleth

If Shibboleth logs that the intended destination did not match the recipient endpoint, compare the two URLs in the IdP log. For HTTP-Redirect, `start_sso` copies the full `SingleSignOnService` location into `Destination` and keeps any existing query parameters before `SAMLRequest`.

In a signed request to Shibboleth IdP 5.3.0 on Tomcat 11.0.30, the IdP compared `/idp/profile/SAML2/Redirect/SSO?binding=redirect` with the same URL without the query. It returned HTTP 400 before checking the signature. With `/idp/profile/SAML2/Redirect/SSO` in metadata, the IdP verified the signature and continued the login flow.

If the path alone selects the correct service and tenant, ask the IdP operator to publish that URL, refresh your trusted metadata and start a new request. If routing depends on a query parameter, arrange a distinct path with the operator first. Keep destination validation enabled and send the [Redirect URL](../reference/conformance/browser-bindings.md#redirect-endpoint-query-policies) unchanged.

## Map attribute names to your fields

Identity providers name the same attribute differently. One sends the email address as `urn:oid:0.9.2342.19200300.100.1.3` with the `uri` format. Another sends the claim URI `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, or the plain name `email`. Store the `Name` and `NameFormat` of each field with the configuration of each identity provider, and read the field by that pair.

```rust
# use saml_rs::{Attribute, AttributeNameFormat, AttributeValue, EntityId, SsoSession};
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

fn values<'s>(session: &'s SsoSession, attribute: &AttributeName) -> &'s [AttributeValue] {
    session
        .attributes()
        .get_by_name_and_format(&attribute.name, &attribute.name_format)
        .map_or(&[][..], Attribute::values)
}

let names = load_attribute_names(session.issuer())?;
let email = values(&session, &names.email)
    .first()
    .ok_or("the identity provider sent no email address")?;
let groups = names
    .groups
    .as_ref()
    .map_or(&[][..], |groups| values(&session, groups));
# Ok(()) }
```

`load_attribute_names` reads the names you stored for that identity provider. Keep the names per identity provider. A `Name` and `NameFormat` pair is unambiguous within one deployment, and another identity provider can use the same plain name for different data.

Read only the attributes you configured. Do not copy an attribute with another `Name` into your fields, because the identity provider chooses that name. When a field your application needs is missing, refuse the login. The other attributes stay in `session.attributes()`.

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
