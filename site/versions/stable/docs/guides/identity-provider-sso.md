---
title: "Identity provider"
description: "Validate a browser SSO request, authenticate the user, and send a signed response."
---

To answer a service provider (SP), prepare its signed metadata, your login URL, and a signing credential.

## Calls

1. Publish a login endpoint and configure signing credentials.
2. Verify the SP metadata with an independently trusted certificate.
3. Pass every POST field, including duplicates, to `receive_login(max_age).post`.
4. [Check the request](#decide-whether-to-authenticate), authenticate the user, and pass the assertion to `respond_login`.

```rust
# use std::time::{Duration, SystemTime};
# use saml_rs::{
#     CertificatePem, Credentials, FormField, IdentityProvider, NameId, NameIdFormat,
#     ReplayCache, SamlError, SpDescriptor, SsoAssertion,
# };
# fn answer(
#     credentials: Credentials,
#     sp_metadata_xml: &str,
#     metadata_signing_cert: CertificatePem,
#     request_fields: Vec<FormField>,
#     mut replay_cache: impl ReplayCache,
#     authenticated_at: SystemTime,
# ) -> Result<(), SamlError> {
let idp = IdentityProvider::builder("https://idp.example.com/metadata")
    .credentials(credentials)
    .sso_post("https://idp.example.com/sso")
    .build()?;

let sp = SpDescriptor::from_signed_metadata(
    "https://sp.example.com/metadata",
    sp_metadata_xml,
    &[metadata_signing_cert],
)?;

let app = idp.service_provider(&sp);
let max_age = Duration::from_secs(300);
let request = app.receive_login(max_age).post(request_fields, &mut replay_cache)?;

let name_id = NameId::new("alice@example.com").with_format(NameIdFormat::EmailAddress);
let assertion = SsoAssertion::new(name_id, authenticated_at);
let response = app.respond_login(&request, assertion).post()?;
# Ok(()) }
```

Return `response.post_form()?.to_html_document()` as `text/html; charset=utf-8` with `response.headers()`. The form submits itself to the SP's assertion consumer service (ACS). If your Content Security Policy blocks inline scripts, add `PostForm::AUTO_SUBMIT_SCRIPT_HASH` to `script-src`.

The IdP builds the assertion `Subject` from the `NameId` and one bearer `SubjectConfirmation`. Pass the actual login time as `authenticated_at` (`SystemTime`). When you reuse a session, pass its original authentication time. The SP can check this `AuthnInstant` against its age limit.

### Receive other bindings

To receive HTTP-Redirect requests, add `.sso_redirect(url)` to the IdP builder.
Pass the raw query to `app.receive_login(max_age).redirect(query, &mut replay_cache)?`. Both bindings use the IdP clock. The example allows five minutes of request age plus five minutes of clock skew.

Use `InMemoryReplayCache` or implement `ReplayCache::check_and_store_live` in shared storage. In one transaction, reject expired or duplicate IDs and store each signed request ID until its deadline. The default implementation returns `SamlError::Unsupported`.

Each call to `sso_post` or `sso_redirect` adds a URL. If several URLs share
a binding, call `receive_sso` with
`validation.with_recipient_endpoint(receiving_url)`. Without that URL,
destination validation returns `SamlError::RecipientEndpointAmbiguous`.

The example publishes only an HTTP-POST login endpoint. For SimpleSign requests,
call `.into_config_builder()?` on the builder and add an endpoint with
`.sso_endpoint(SsoEndpoint::simple_sign(url)?)`. Pass the result of `.build()?`
to `IdentityProvider::new` before calling
`app.receive_login(max_age).simple_sign(fields, cache)?`. To answer with
`app.respond_login(&request, assertion).simple_sign()?`, the SP must advertise
a matching `AcsEndpoint::simple_sign`.

For [HTTP-Artifact](../reference/conformance/web-browser-sso-artifact.md),
configure a SOAP resolution endpoint with `IdpConfigBuilder::artifact_resolution_service`.
Use its index in the delivery settings. The SP must advertise an
`AcsEndpoint::artifact`. Then call
`app.respond_login(&request, assertion).artifact(delivery, store)?` and
serve the resolution endpoint with `idp.answer_artifact_resolve`.

If the user starts at the IdP, call `app.initiate_login(assertion).post()?`
after authentication. Confirm that the SP allows unsolicited logins.
Use `respond_login` when you have a request to answer.

If authentication fails, send an error status without an assertion.
Only include a `status_message` safe to show the SP and browser.

```rust
# use saml_rs::{
#     AuthnRequest, IdentityProvider, Received, SamlError, SpDescriptor, SsoOutcome, Status,
# };
# fn refuse(idp: IdentityProvider, sp: SpDescriptor, request: Received<AuthnRequest>) -> Result<(), SamlError> {
let response = idp.service_provider(&sp)
	.respond_login(&request, SsoOutcome::Failure(Status::responder()))
	.status_message("Sign-in cancelled.")
	.post()?;
# Ok(()) }
```

`SsoOutcome::Failure` with a top-level `Success` status returns `SamlError::Invalid`.

The IdP echoes `RelayState` unchanged. Use `LoginResponse::relay_state` only if the request omitted it or the response is unsolicited.

A successful response carries an authentication statement. An IdP that advertises Single Logout includes its session index. See [SSO generation](../reference/conformance/web-browser-sso-generation.md).

## Share a login URL across service providers

If several SPs use one URL, look up the issuer in a local map of trusted descriptors.
The issuer is unauthenticated at lookup time. Never fetch metadata from that URL.

```rust
# use saml_rs::{AuthnRequest, IdentityProvider, Inbound, RespondSso, SamlError, SamlValidationContext, SpDescriptor, SsoAssertion};
# fn answer(idp: &IdentityProvider, trusted: &std::collections::HashMap<String, SpDescriptor>,
# input: Inbound<AuthnRequest>, validation: SamlValidationContext<'_>, assertion: SsoAssertion) -> Result<(), SamlError> {
let (sp, request) = idp.receive_sso_with_resolver(input, validation, |issuer| {
    trusted.get(issuer)
})?;
let response = idp.respond_sso(sp, &request, assertion, RespondSso::post())?;
# Ok(()) }
```

Keep the selected descriptor with the request across the login page.
If both parties allow unsigned requests, check `request.authentication()` before relying on the request content.
To answer an `AuthnRequestRefused` error, retain the descriptor in the lookup closure as well.

## Receive a request or return a refusal

For Redirect, pass the raw query to `Inbound::redirect`. On a shared POST
and SimpleSign login URL, preserve all decoded fields and select the
binding by the presence of `Signature`. A lone `SigAlg` does not sign a form.

```rust
# use saml_rs::{FormField, IdentityProvider, Inbound, RespondSso, SamlError, SamlValidationContext, SpDescriptor};
# fn receive(idp: &IdentityProvider, sp: &SpDescriptor, fields: Vec<FormField>, validation: SamlValidationContext<'_>) -> Result<(), SamlError> {
# fn send(response: saml_rs::Outbound<saml_rs::SsoResponse>) -> Result<(), SamlError> { unimplemented!() }
let input = if fields.iter().any(|field| field.name() == "Signature") {
    Inbound::simple_sign(fields)
} else {
    Inbound::post(fields)
};
let request = match idp.receive_sso(sp, input, validation) {
    Ok(request) => request,
    Err(SamlError::AuthnRequestRefused { refusal, .. }) => {
        let response = idp.respond_sso_refusal(sp, &refusal, RespondSso::post())?;
        return send(response);
    }
    Err(error) => return Err(error),
};
# Ok(()) }
```

On a dedicated SimpleSign URL, use `Inbound::simple_sign(fields)` even
without `Signature`. The POST signature rules then apply at the SimpleSign
destination. Never retry a failed verification as POST.

Here `send` returns the form and headers as in [Calls](#calls). This partner
accepts POST refusals. Pass the same trusted SP descriptor to
`respond_sso_refusal`. For example, a request for a Redirect response
gets a correlated `UnsupportedBinding` error at the default POST ACS.
If the library cannot deliver the refusal or returns any other receive
error, show a local error. Never post to a URL copied from the request.

## Decide whether to authenticate

[Shibboleth IdP 5.3.0](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/conf/saml-binding-config.xml#L82-L86)
lists POST, SimpleSign, then Artifact for outgoing SSO responses. If you
support only the first two, check them in that order before login.
An explicit `ProtocolBinding`, indexed ACS, or ACS URL constrains the
choice. With no requested endpoint, the IdP uses the default ACS for
the selected binding. The examples compile against saml-rs. The comparison
uses Shibboleth's configuration. These examples have not been tested
against a live provider.

```rust
# use saml_rs::{AuthnRequest, IdentityProvider, Received, RespondSso, SamlError, SpDescriptor, SsoOutcome, Status, SubordinateStatusCode, SsoAssertionLocation, SsoResponseBinding};
# fn authenticate(request: &Received<AuthnRequest>) -> Result<SsoOutcome, SamlError> { unimplemented!() }
# fn decide(idp: &IdentityProvider, sp: &SpDescriptor, request: &Received<AuthnRequest>) -> Result<(), SamlError> {
let (location, options) = match idp.sso_assertion_location(sp, request, SsoResponseBinding::Post) {
    Ok(location) => (location, RespondSso::post()),
    Err(_) => (
        idp.sso_assertion_location(sp, request, SsoResponseBinding::SimpleSign)?,
        RespondSso::simple_sign(),
    ),
};
let outcome = match location {
    SsoAssertionLocation::Published(_) => authenticate(request)?,
    SsoAssertionLocation::UnpublishedProtocolBinding => SsoOutcome::Failure(
        Status::requester().with_subordinate(SubordinateStatusCode::unsupported_binding()),
    ),
    _ => SsoOutcome::Failure(Status::requester()),
};
let response = idp.respond_sso(sp, request, outcome, options)?;
# Ok(()) }
```

Only the location check considers a second binding. If neither check
succeeds, stop locally. For example, an Artifact-only ACS needs the
[Artifact flow](../reference/conformance/web-browser-sso-artifact.md).

An unpublished selection gives the same result for every binding. Skip
login and send only an error. This example uses the default POST ACS in
trusted metadata for that error, including for a stale index. If the SP
has no such ACS or `respond_sso` fails, show a local error. Do not resend.

For a published ACS, `authenticate` must apply the checks below. Keep the
selected binding with the [request during login](#keep-the-request-while-the-user-signs-in).
Use it again when you call `respond_sso`, which checks the metadata again.

Before showing a login page or reusing a session, check the limits on `request.message()`. Your application enforces them.

- If `force_authn()` returns `Some(ForceAuthn::Required)`, authenticate again.
- If `passive()` returns `Some(IsPassive::Required)`, avoid all prompts. Reuse a session or authenticate without interaction. If both flags are required, authenticate again without interaction, for example with a client certificate.
- If `requested_authn_context()` supplies references, check them in preference order. A reused session must also meet the requested context.

Choose the authentication context by comparison mode.

- For `AuthnContextComparison::Exact`, pass a requested reference to `SsoAssertion::authn_context`. `respond_sso` rejects any other context on success.
- For `Minimum`, `Better`, or `Maximum`, rank your methods by strength. For `Maximum`, choose the strongest method no stronger than a requested one. Configure `IdpConfigBuilder::authn_context_strengths` so `respond_sso` checks the ranking. Without a ranking, `Minimum` and `Maximum` accept only requested contexts. `Better` accepts none.

In `authenticate`, return `Ok(SsoOutcome::Success(assertion))` on success.
If the user cannot sign in without interaction and the request requires
`IsPassive`, return the failure below. The same `respond_sso` call sends
either outcome with the options selected before login.

```rust
# use saml_rs::{SamlError, SsoOutcome, Status, SubordinateStatusCode};
# fn refuse() -> Result<SsoOutcome, SamlError> {
let no_passive = Status::responder()
    .with_subordinate(SubordinateStatusCode::no_passive());
return Ok(SsoOutcome::Failure(no_passive));
# }
```

For a requested context you cannot meet, use `SubordinateStatusCode::no_authn_context()` in place of `NoPassive`.

## Keep the request while the user signs in

`respond_sso` needs the `Received<AuthnRequest>` from `receive_sso`. You can clone it and share it across threads, but you cannot serialize it.

- For one process, keep the request in memory. Store only a random lookup ID in a cookie. Route the whole login to that process. Remove the request when you answer. A restart loses pending logins.
- For multiple nodes, save the binding, raw input, and original validation time on the server. Keep the raw Redirect query or every POST or SimpleSign field. After login, any node can call `receive_sso` again with that input.

The example uses POST both ways. If you support several response bindings, save the chosen binding with the request.

Build the context of the second call as you built the first, with the stored time and `ReplayPolicy::NoCache`:

```rust
# use std::time::{Duration, SystemTime};
# use saml_rs::{
#     FormField, IdentityProvider, Inbound, ReplayCache, ReplayPolicy, RespondSso, SamlError,
#     SamlValidationContext, SpDescriptor, SsoAssertion,
# };
# struct StoredRequest { fields: Vec<FormField>, received_at: SystemTime }
# struct Sessions;
# impl Sessions {
#     fn store(&mut self, login_id: u64, request: StoredRequest) {}
#     fn take(&mut self, login_id: u64) -> Result<StoredRequest, SamlError> { unimplemented!() }
# }
# fn keep(
#     idp: IdentityProvider,
#     sp: SpDescriptor,
#     fields: Vec<FormField>,
#     received_at: SystemTime,
#     mut cache: impl ReplayCache,
#     retention: Duration,
#     mut session: Sessions,
#     login_id: u64,
#     assertion: SsoAssertion,
# ) -> Result<(), SamlError> {
let first = idp.receive_sso(
    &sp,
    Inbound::post(fields.clone()),
    SamlValidationContext::with_cache(received_at, &mut cache)
        .with_replay_retention(retention),
)?;
session.store(login_id, StoredRequest { fields, received_at });

// After the login, on any node:
let stored = session.take(login_id)?;
let request = idp.receive_sso(
    &sp,
    Inbound::post(stored.fields),
    SamlValidationContext::new(stored.received_at, ReplayPolicy::NoCache),
)?;
let response = idp.respond_sso(&sp, &request, assertion, RespondSso::post())?;
# Ok(()) }
```

Keep the input on the server and remove it atomically when you answer. The second call trusts the stored time so slow logins stay within `RequestAgePolicy`. It skips the cache because the first call already recorded signed IDs. Reusing the cache would return `SamlError::ReplayDetected`.

The second call checks the request against the current SP descriptor. [Send a refusal](#receive-a-request-or-return-a-refusal) for `SamlError::AuthnRequestRefused`. Show a local error for other failures, such as a signing key missing from refreshed metadata.

## Encrypted assertions

The IdP signs POST and Artifact responses. `IdentityProvider::issue_artifact` stores supplied XML without signing it. SimpleSign uses a detached signature.

If SP metadata sets `WantAssertionsSigned` to `true` or `1`, the IdP also signs each assertion before encryption. The response signature covers the ciphertext, as Approved Errata 05 E93 recommends for CBC.

To encrypt assertions for every SP, set `XmlEncryptionPolicy::assertions` to `AssertionEncryptionPolicy::EncryptAssertions`.

When `NameIDPolicy` requests `encrypted`, pass the identifier in its actual format. The IdP uses the SP's encryption key to write an `EncryptedID` for that response. If the SP publishes no usable key, send `SsoOutcome::Failure` with an error status.

To encrypt subject identifiers for every SP, set `XmlEncryptionPolicy::identifiers` to `IdentifierEncryptionPolicy::EncryptIdentifiers`.

For one response, choose the requirements from your agreement with the SP.
After `respond_login` or `initiate_login`, call `.require_encrypted_id()`
for the subject identifier or `.require_encrypted_assertion()` for the whole
assertion. Chain both to put an `EncryptedID` inside an `EncryptedAssertion`.
Then call `.post()`, `.simple_sign()` or `.artifact(delivery, store)`.

These requirements add to the IdP policy and `NameIDPolicy`. If the SP has no
usable key, issuance fails. Do not retry with weaker requirements.

## Attributes and name identifiers

Use `request.message().name_id_policy()` to read the requested format. If the request names a specific standard format, supply an identifier in that format for the authenticated principal. When a requested `SPNameQualifier` applies, pass it with `with_sp_name_qualifier`.

If the request combines the `entity` format with `SPNameQualifier`, send a failure outcome. SAML requires entity identifiers to omit qualifiers.

Pass the attributes with `SsoAssertion::attributes`. `with_name_format` sets an attribute's format: `Unspecified`, `Uri`, `Basic`, or `Custom` for another URI. An attribute without it has no `NameFormat`, which SAML reads as `Unspecified`.

`with_friendly_name` adds a `FriendlyName`, a readable label such as `mail` for an OID name. The service provider still identifies the attribute by its `Name` and `NameFormat`.

Configure each SP's `Name` and `NameFormat` for each field. Omit fields without a mapping.

```rust
# use std::time::SystemTime;
# use saml_rs::{
#     Attribute, AttributeNameFormat, AttributeValue, Attributes, AuthnRequest, IdentityProvider, NameId,
#     Received, RespondSso, SamlError, SpDescriptor, SsoAssertion,
# };
# fn respond(
#     idp: IdentityProvider,
#     sp: SpDescriptor,
#     request: Received<AuthnRequest>,
#     name_id: NameId,
#     authenticated_at: SystemTime,
# ) -> Result<(), SamlError> {
let attributes = Attributes::new([
    Attribute::new(
        "urn:oid:0.9.2342.19200300.100.1.3",
        [AttributeValue::new("alice@example.com")],
    )
    .with_name_format(AttributeNameFormat::Uri)
    .with_friendly_name("mail"),
    Attribute::new(
        "eduPersonAffiliation",
        [AttributeValue::new("member"), AttributeValue::new("staff")],
    )
    .with_name_format(AttributeNameFormat::Basic),
]);

let response = idp.respond_sso(
    &sp,
    &request,
    SsoAssertion::new(name_id, authenticated_at).attributes(attributes),
    RespondSso::post(),
)?;
# Ok(()) }
```

A `Basic` name that is not an XML name is rejected.

### Select attributes for an SP

Apply your release policy before calling `SsoAssertion::attributes`. Send no attributes to SPs outside that policy.

To resolve `AttributeConsumingServiceIndex`, pass the original SP descriptor and the planned response binding. The lookup uses the role that publishes the response endpoint.

```rust
# use saml_rs::{AuthnRequest, IdentityProvider, Received, SamlError, SpDescriptor, SsoResponseBinding};
# fn requested(idp: &IdentityProvider, sp: &SpDescriptor, request: &Received<AuthnRequest>) -> Result<(), SamlError> {
use saml_rs::metadata::AttributeConsumingServiceSelection as Selection;

let selection = idp.attribute_consuming_service(sp, request, SsoResponseBinding::Post)?;
let requested = match selection {
    Selection::Requested(service) | Selection::Default(service) => service.requested_attributes,
    _ => Vec::new(),
};
# Ok(()) }
```

This example uses the default only when the request omitted the index. `UnknownIndex` includes the index and any fallback service. You can check another trusted mapping instead. Authenticate the metadata before relying on it. Treat an unsigned request as advice. Apply your release policy even when the SP sets `isRequired`.

### Check federation metadata

Trust an entity category only if the metadata source can vouch for it. An SP can claim any category in its own metadata. This example uses the attribute names in `bundle` for REFEDS Research and Scholarship.

```rust
# use saml_rs::{Attribute, Attributes, SamlError, SpDescriptor};
# fn release(sp: SpDescriptor, user_attributes: Vec<Attribute>, bundle: &[&str]) -> Result<(), SamlError> {
const RESEARCH_AND_SCHOLARSHIP: &str = "http://refeds.org/category/research-and-scholarship";

let research_and_scholarship = sp
    .entity_attributes()?
    .entity_categories()
    .contains(&RESEARCH_AND_SCHOLARSHIP);
let released: Attributes = user_attributes
    .into_iter()
    .filter(|attribute| research_and_scholarship && bundle.contains(&attribute.name()))
    .collect();
# Ok(()) }
```

Import the federation aggregate with `MetadataAggregate` and `MetadataTrustPolicy::RequireSignature`. Use `MetadataTrustPolicy::Unverified` only after authenticating the aggregate through another channel.

In an aggregate such as eduGAIN, compare `sp.registration_authority()?` exactly with the federation identifier before applying its rules. Trust this claim only under the same conditions as an entity category. `MetadataTrustPolicy::RequireRegistrationAuthoritySignature` checks the signer independently of this value.

### Issue subject and pairwise identifiers

Use `SubjectId::try_new` or `PairwiseId::try_new` to validate `uniqueID@scope` syntax. The IdP rejects mixed case in the unique ID and, by default, uppercase ASCII letters in the scope.

```rust
# use saml_rs::{Attribute, Attributes, PairwiseId, SamlError, SubjectId};
# fn identify(unique_id: &str) -> Result<(), SamlError> {
let attributes = Attributes::new([
    Attribute::from(SubjectId::try_new("idm123456789@example.com")?),
    Attribute::from(PairwiseId::try_new(format!("{unique_id}@example.com"))?),
]);
# Ok(()) }
```

Keep `pairwise-id` stable for each user and SP. Give the same user a different value at each other SP. See `PairwiseId` for a derivation example.

Read `subject-id:req` with `sp.entity_attributes()?.subject_id_requirement()?`. saml2int requires this check. Send the requested identifier if allowed. Otherwise omit it or return a failure.

If you publish metadata for these identifiers, pass the scopes you issue to `IdpConfigBuilder::scopes`. For a saml2int deployment, list each scope as a `MetadataScope` with `regexp: false`. The scopes appear in the IdP role's `Extensions`. See [IdP scope declarations](../reference/conformance/metadata-and-replay.md#idp-scope-declarations).

If your deployment uses a scope such as `UGent.be`, call `IdpConfigBuilder::allow_uppercase_scopes()`. This lets you publish the literal scope and issue identifiers such as `alice@UGent.be`. Use the same case in both places because service providers compare literal scopes case-sensitively.

### Generate name identifiers

Use `NameId::generate_transient()` for a new opaque value on each call. For a persistent ID, call `NameId::generate_persistent()` once per user and SP. Enforce uniqueness on that pair so concurrent logins use the same stored value. Reuse it with `NameId::persistent(stored)` only for that pair.

Even with `NameId::new` and `with_format`, issuance rejects persistent or transient values over 256 characters. See [SAML-defined identifiers](../reference/conformance/identifiers.md).

### Keep persistent identifiers when you replace Shibboleth IdP

Before you switch issuers or retire the old generator, record which identifier each SP uses to find an account. [Shibboleth SP 3.6.1's attribute map](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/configs/attribute-map.xml#L44-L52) calls both the subject's persistent `NameID` and the `NameID` inside `eduPersonTargetedID` by the local name `persistent-id`. Capture each separately. They can have different values and qualifiers.

For each source, index the mapping by a permanent principal ID, the issuing IdP entity ID, and the SP or affiliation entity ID. Check the [Shibboleth IdP 5.3.0 generator configuration](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/conf/saml-nameid-system.xml#L27-L91) and your local overrides.

- For stored IDs, export the active rows. In the default `shibpid` table, match `localEntity`, `peerEntity`, and `localId` to the issuer, recipient, and source attribute. Verify the principal against your directory. Preserve `persistentId` and any `peerProvidedId`. Keep deactivated IDs reserved. A stored ID can start as a computed value, so prefer the current row over a fresh computation.
- For computed IDs, run the old generator for every existing principal and recipient and save the outputs. Use the original source attribute, entity IDs, salt selection, exceptions, digest, and encoding. If you cannot enumerate every pair, keep the old lookup available until you can distinguish a new account from a missing mapping.

Freeze changes during the export or replay changes through the switch. Check that each active key has one value and that no value identifies two principals for the same issuer and recipient. Stop on conflicts or missing links. Generate a new value only for a confirmed new mapping.

Rebuild each persistent `NameID` with `NameId::persistent`. Preserve case and the original qualifier presence where [Core §8.3.7](../reference/conformance/identifiers.md#issued-name-identifiers) permits it.

- Set `with_name_qualifier` to the original creator. You can omit it only when the context identifies that creator. If a different IdP now issues the assertion, name the original creator explicitly.
- Set `with_sp_name_qualifier` to the original SP or affiliation. Omit it only for a message solely for the SP it would name.
- Use `with_sp_provided_id` for the latest alternative ID the SP or affiliation registered. Omit it if there is none.

Before issuing a shared persistent identifier, verify that the requesting SP belongs to the named affiliation. If you cannot establish membership, pass `SsoOutcome::Failure`. The crate does not check membership.

Before switching traffic, compare each old identifier with its replacement and [check the SP's account lookup](service-provider-sso.md#check-account-links-before-you-replace-shibboleth-sp). If the issuer or qualifiers change, agree on an explicit account mapping with the SP first.

### Send `eduPersonTargetedID`

`eduPersonTargetedID` is deprecated in favor of `pairwise-id`, but some service providers still identify accounts by it. Its value is a persistent `NameID` element inside the `AttributeValue`. Shibboleth SP 3 reads only that form. Build the value from a `NameId` with `AttributeValue::from`:

```rust
# use saml_rs::{Attribute, AttributeNameFormat, AttributeValue, NameId, SamlError};
# fn targeted_id(stored_value: String, sp_entity_id: &str) -> Result<(), SamlError> {
let targeted_id = NameId::persistent(stored_value)?
    .with_name_qualifier("https://idp.example.org/idp")
    .with_sp_name_qualifier(sp_entity_id);
let eptid = Attribute::new(
    "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
    [AttributeValue::from(targeted_id)],
)
.with_name_format(AttributeNameFormat::Uri)
.with_friendly_name("eduPersonTargetedID");
# Ok(()) }
```

For a new principal, create the value with `NameId::generate_persistent()` and store it for that principal and service provider.

To keep account links after a move from another identity provider, send each principal the same `NameID` that the old identity provider sent:

1. Copy each value from the old identity provider into your store, keyed by principal and service provider. [PySAML2 7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/eptid.py) keeps them in its `edu_person_targeted_id` database under `<SP entity ID>__<user ID>`, and each value is `<IdP entity ID>!<SP entity ID>!<hex digest>`. Send the value unchanged.
2. Send the same `Format` and qualifiers that the old identity provider sent. PySAML2 sends the persistent format and no qualifiers by default, so build the `NameId` with `NameId::persistent(stored_value)` and add no qualifier. A service provider that compares the whole `NameID` then sees the identifier it stored. [Shibboleth SP 3.5.0](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/shibsp/attribute/NameIDAttributeDecoder.cpp) keys an account on `NameQualifier!SPNameQualifier!value` and, with its default attribute map, fills a missing qualifier with the entity IDs.
3. Keep the identity provider's entity ID, because Shibboleth SP puts it in that key.
4. Send `pairwise-id` in the same assertion, so that each service provider can map its accounts to `pairwise-id` before it stops reading `eduPersonTargetedID`.

## Discovery cookie

After authentication, set the `_saml_idp` cookie yourself. `respond_sso` omits it. The SP API neither reads nor sets this cookie.

```rust
# use saml_rs::{CommonDomainCookieLifetime, IdentityProvider, RememberIdentityProvider, SamlError};
# fn remember(idp: IdentityProvider) -> Result<(), SamlError> {
let cookie = idp.common_domain_cookie(RememberIdentityProvider::new(
    "example.org",
    CommonDomainCookieLifetime::Session,
))?;
# Ok(()) }
```

Pass the common domain without a leading period. The cookie domain is `.example.org`, the path is `/`, and the cookie is `Secure`. The rules are in [Identity Provider Discovery](../reference/conformance/identity-provider-discovery.md).

## Next

The paired flow is [Service provider](service-provider-sso.md). A round trip that includes logout is [`examples/slo.rs`](https://github.com/salasebas/saml-rs/blob/v0.9.0/examples/slo.rs).
