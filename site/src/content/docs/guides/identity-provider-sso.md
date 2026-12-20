---
title: "Identity provider"
description: "Validate a browser login request, authenticate the user, and send a signed SSO response."
---

Use your identity provider (IdP) signing credentials, a login URL, and signed metadata for the service provider (SP). Trust the metadata signing certificate before you import the metadata.

## Calls

For HTTP-POST, pass every decoded form field to `receive_login`, including duplicates. If both parties allow unsigned requests, check `request.authentication()` before trusting the contents.

Before you issue the assertion, [check the request and authenticate the user](#decide-whether-to-authenticate). Use the user's verified mail address and release only roles the SP may receive. `NameId::email_address` sets the format without verifying ownership. For `authenticated_at`, pass the original login time even if you reuse a session. The SP can check that time in `AuthnInstant`.

```rust
# use std::time::{Duration, SystemTime};
# use saml_rs::{
#     AttributeNameFormat, Attributes, CertificatePem, Credentials,
#     AuthnRequest, EndpointUrl, FormField, IdentityProvider, NameId, Received, SsoOutcome, SsoEndpoint, SsoRequestBinding,
#     ReplayCache, SamlError, SpDescriptor, SsoAssertion,
# };
# struct User { email: String, mail: String, roles: Vec<String>, authenticated_at: SystemTime }
# fn authenticate_and_authorize(request: &Received<AuthnRequest>) -> Result<Option<User>, SamlError> { unimplemented!() }
# fn answer(
#     credentials: Credentials,
#     sp_metadata_xml: &str,
#     metadata_signing_cert: CertificatePem,
#     request_fields: Vec<FormField>,
#     mut replay_cache: impl ReplayCache,
# ) -> Result<(), SamlError> {
let login_url = EndpointUrl::try_new("https://idp.example.com/sso")?;
let idp = IdentityProvider::builder("https://idp.example.com/metadata")
    .credentials(credentials)
    .sso_endpoint(SsoEndpoint::new(SsoRequestBinding::Post, login_url.clone()))
    .build()?;

let sp = SpDescriptor::from_signed_metadata(
    "https://sp.example.com/metadata",
    sp_metadata_xml,
    &[metadata_signing_cert],
)?;

let app = idp.service_provider(&sp);
let max_age = Duration::from_secs(300);
let request = app.receive_login(max_age)
	.recipient_endpoint(login_url)
	.post(request_fields, &mut replay_cache)?;

let response = match authenticate_and_authorize(&request)? {
	Some(user) => {
		let basic = AttributeNameFormat::Basic;
		let mut attributes = vec![basic.text("mail", [user.mail])];
		if !user.roles.is_empty() {
			attributes.push(basic.text("role", user.roles));
		}
		let name_id = NameId::email_address(user.email);
		let assertion = SsoAssertion::new(name_id, user.authenticated_at)
			.attributes(Attributes::new(attributes));
		app.respond_login(&request, assertion).post()?
	}
	None => app.respond_login(&request, SsoOutcome::request_denied()).post()?,
};
# Ok(()) }
```

Implement `authenticate_and_authorize` in your application. Return `None` to
deny an accepted request. Keep the explicit public recipient in production,
especially when several routes accept the same binding. The local Axum IdP
can omit it because it registers a single Redirect URL.

The [paired SP](service-provider-sso.md#calls) requires one nonempty `mail` value.
Omit `role` if you have no roles to release.

Return `response.post_form()?.to_html_document()` as `text/html; charset=utf-8` with the headers from `response.headers()`. The browser submits the form to the SP's assertion consumer service (ACS). If your Content Security Policy blocks inline scripts, add `PostForm::AUTO_SUBMIT_SCRIPT_HASH` to `script-src`.

The IdP writes the `NameId` and one bearer `SubjectConfirmation` into the assertion's `Subject`. It includes an authentication statement and, if it advertises Single Logout, a session index. See [SSO generation](../reference/conformance/web-browser-sso-generation.md).

The IdP echoes `RelayState` unchanged. Set `LoginResponse::relay_state` only if the request omitted it or the login was unsolicited.

### Reject replays

`receive_login` uses the IdP clock. This example accepts requests up to five minutes old plus five minutes of default clock skew.
To allow no skew, call `app.receive_login(max_age).clock_skew(ClockSkew::strict())`.
The replay deadline includes the configured tolerance for late requests.

Use `InMemoryReplayCache` for one process. For a shared store, implement `ReplayCache::check_and_store_live`. In one transaction, reject expired deadlines and duplicates, then store the authenticated request ID until the deadline. Return `SamlError::replay_expired()` if the store's clock has reached the deadline. The default implementation returns `SamlError::Unsupported`.

### Report a failed login

To decline an accepted request, send `SsoOutcome::request_denied()`. The SP receives `Responder` with `RequestDenied` and no assertion. Include only a `status_message` safe for the SP and browser to see.

```rust
# use saml_rs::{
#     AuthnRequest, IdentityProvider, Received, SamlError, SpDescriptor, SsoOutcome,
# };
# fn refuse(idp: IdentityProvider, sp: SpDescriptor, request: Received<AuthnRequest>) -> Result<(), SamlError> {
let response = idp.service_provider(&sp)
	.respond_login(&request, SsoOutcome::request_denied())
	.status_message("Sign-in cancelled.")
	.post()?;
# Ok(()) }
```

The SP can read the status with `error.status()` for diagnostics. An error
response can be unsigned and omit `InResponseTo`. Never create a session
from an error response. Run the
[denied login example](../tutorial/run-the-sso-example.md#decline-a-login) to see the result.

For another error status, use `SsoOutcome::Failure`. A top-level `Success` status here returns `SamlError::Invalid`. If validation refused the request, [return the original refusal](#receive-a-request-or-return-a-refusal).

### Start login at the IdP

Confirm that the SP accepts unsolicited logins. After authentication, call `app.initiate_login(assertion).post()?`. If you received a request, use `respond_login` instead.

## Choose a binding

For HTTP-Redirect, add `.sso_redirect(url)` to the IdP builder. Pass the raw query string to `app.receive_login(max_age).redirect(query, &mut replay_cache)?`.

Each call to `sso_post` or `sso_redirect` adds a URL. If several URLs share
a binding, supply the public URL of the receiving route from trusted configuration.
Without that URL, the `Destination` check returns `SamlError::RecipientEndpointAmbiguous`.

```rust
# use saml_rs::{EndpointUrl, Inbound, ReplayCache, SamlError, ServiceProviderPeer};
# use std::time::Duration;
# fn receive(app: ServiceProviderPeer<'_>, max_age: Duration, receiving_url: EndpointUrl, pairs: Vec<(String, String)>, cache: &mut dyn ReplayCache) -> Result<(), SamlError> {
let input = Inbound::post_pairs(pairs);
let request = app.receive_login(max_age)
	.recipient_endpoint(receiving_url)
	.inbound(input, cache)?;
# Ok(()) }
```

### HTTP-POST-SimpleSign

Add `.sso_simple_sign(url)` to the IdP builder. The builder validates the URL when you call `build()`, `build_config()`, or `into_config_builder()`.
If you already have a validated `SsoEndpoint`, pass it to `.sso_endpoint(endpoint)`. Both calls preserve registration order.
Use distinct paths for POST and SimpleSign in web adapters.
Receive the form with `app.receive_login(max_age).simple_sign(fields, cache)?`.

To send SimpleSign responses through a web adapter, call `Idp::allow_simple_sign_responses()` separately.
To reply with `app.respond_login(&request, assertion).simple_sign()?`, check that the SP advertises `AcsEndpoint::simple_sign`.

### HTTP-Artifact

For [HTTP-Artifact](../reference/conformance/web-browser-sso-artifact.md),
configure a SOAP resolution endpoint with `.artifact_resolution_service(service)` on the IdP builder.
Use its index in the delivery settings. The SP must advertise an
`AcsEndpoint::artifact`. Then call
`app.respond_login(&request, assertion).artifact(delivery, store)?`.

At the resolution endpoint, select the SP you authenticated and authorized.
Call `app.answer_artifact_resolve(xml, received_at, store, channel)?` with the
handler's URL and the actual channel protection. For authentication by XML
signature, select a trusted descriptor for [signature verification](../reference/conformance/artifact-resolution.md).
The issuer alone does not authenticate the SP.

## Share a login URL across service providers

If several SPs use one URL, look up the issuer in a local map of trusted descriptors.
The issuer is unauthenticated at lookup time. Never fetch metadata from that URL.

```rust
# use saml_rs::{AuthnRequest, EndpointUrl, IdentityProvider, Inbound, ReplayCache, SamlError, SpDescriptor, SsoAssertion};
# fn answer(idp: &IdentityProvider, trusted: &std::collections::HashMap<String, SpDescriptor>,
# input: Inbound<AuthnRequest>, login_url: EndpointUrl, cache: &mut dyn ReplayCache, assertion: SsoAssertion) -> Result<(), SamlError> {
let max_age = std::time::Duration::from_secs(300);
let (sp, request) = idp.receive_login(max_age)
    .resolve_with(|issuer| trusted.get(issuer))
    .recipient_endpoint(login_url)
    .inbound(input, cache)?;
let response = idp.service_provider(sp).respond_login(&request, assertion).post()?;
# Ok(()) }
```

Use the handler's configured public URL for `login_url`.
Check `request.authentication()` before you rely on the contents of a request that can arrive unsigned.
Keep the selected descriptor with the request across the login page.
To answer an `AuthnRequestRefused` error, retain the descriptor in the lookup closure as well.
For a custom replay retention period, pass your validation context to `receive_sso_with_resolver`.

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

Pass the same trusted SP descriptor to `respond_sso_refusal`. With the peer API, call `app.respond_login_refusal(&refusal).post()?`. Here the SP accepts POST refusals, and `send` returns the [form and headers](#calls). A request for a Redirect response gets `UnsupportedBinding` at the default POST ACS.

If refusal delivery fails or you receive any other error, show a local error. Never post to a URL copied from the request.

## Decide whether to authenticate

Check the ACS before login. The request can constrain the choice by `ProtocolBinding`, ACS index, or ACS URL. Otherwise, the IdP uses the default ACS for the selected binding.

This example tries POST before SimpleSign, following [Shibboleth IdP 5.3.0](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/conf/saml-binding-config.xml#L82-L86). That configuration also lists Artifact last. The example has not been tested against a live provider.

```rust
# use saml_rs::{AuthnRequest, IdentityProvider, Received, SamlError, SpDescriptor, SsoOutcome, Status, SubordinateStatusCode, SsoAssertionLocation, SsoResponseBinding};
# fn authenticate(request: &Received<AuthnRequest>) -> Result<SsoOutcome, SamlError> { unimplemented!() }
# fn decide(idp: &IdentityProvider, sp: &SpDescriptor, request: &Received<AuthnRequest>) -> Result<(), SamlError> {
let app = idp.service_provider(sp);
let outcome = |location| match location {
	SsoAssertionLocation::Published(_) => authenticate(request),
	SsoAssertionLocation::UnpublishedProtocolBinding => Ok(SsoOutcome::Failure(
		Status::requester().with_subordinate(SubordinateStatusCode::unsupported_binding()),
	)),
	_ => Ok(SsoOutcome::Failure(Status::requester())),
};
let response = match app.sso_assertion_location(request, SsoResponseBinding::Post) {
	Ok(location) => app.respond_login(request, outcome(location)?).post()?,
	Err(_) => {
		let location = app.sso_assertion_location(request, SsoResponseBinding::SimpleSign)?;
		app.respond_login(request, outcome(location)?).simple_sign()?
	}
};
# Ok(()) }
```

Try a second binding only during the location check. If both checks fail, stop locally. An Artifact-only ACS needs the [Artifact flow](../reference/conformance/web-browser-sso-artifact.md).

For an unpublished selection, including a stale index, skip login. This example sends an error to the default POST ACS in trusted metadata. If that ACS is missing or issuance fails, show a local error. Do not resend.

For a published ACS, [keep the binding with the request](#keep-the-request-while-the-user-signs-in). Use it when you answer. The IdP checks the metadata again.

### Apply the authentication requirements

Check `request.message()` before you show a login page or reuse a session.

- If `requires_fresh_authentication()` returns `true`, authenticate again. Use `force_authn()` to distinguish an omitted flag from explicit `false`. Check `request.authentication()` separately before trusting the message.
- If `passive()` returns `Some(IsPassive::Required)`, avoid all user interaction. Reuse an eligible session or authenticate without a prompt. If both flags are required, authenticate again without a prompt.
- If `requested_authn_context()` specifies contexts, consider them in preference order. A reused session must satisfy the same comparison.

- With `AuthnContextComparison::Exact`, pass one of the requested references to `SsoAssertion::authn_context`. `respond_sso` rejects a success response with any other context.
- For `Minimum`, `Better`, or `Maximum`, rank your methods with `AuthnContextStrengths`. Set the ranking with `IdpConfigBuilder::authn_context_strengths` so `respond_sso` checks the issued context. Borrow it from `idp.authn_context_strengths()` when choosing a method. Without this setting, the application alone enforces these three comparisons.

Before you reuse a session, call `strengths.satisfies(requested, &context)` with its `AuthnContextReference`. If the method has both a class and a declaration, pass `AuthnContextCandidate::with_declaration(&class, &declaration)?` as the second argument. The check uses the kind the SP requested. For `Maximum`, choose the strongest available method that passes. A match alone does not authorize session reuse.

Return `Ok(SsoOutcome::Success(assertion))` on success. If the SP requires passive login and you cannot authenticate without interaction, return `NoPassive`.

```rust
# use saml_rs::{SamlError, SsoOutcome, Status, SubordinateStatusCode};
# fn refuse() -> Result<SsoOutcome, SamlError> {
let no_passive = Status::responder()
    .with_subordinate(SubordinateStatusCode::no_passive());
return Ok(SsoOutcome::Failure(no_passive));
# }
```

For a requested context you cannot meet, use `SubordinateStatusCode::no_authn_context()` in place of `NoPassive`.

### Preserve the authentication context when proxying

Append the authorities you trust from the upstream assertion in their original order. Add the IdP you contacted last. Both calls preserve the class and declaration references.

```rust
# use saml_rs::{SamlError, SsoAssertion};
# fn proxy(assertion: SsoAssertion, trusted_authorities: &[String], upstream_idp: &str) -> Result<SsoAssertion, SamlError> {
assertion
	.authenticating_authorities(trusted_authorities)?
	.authenticating_authority(upstream_idp)
# }
```

## Keep the request while the user signs in

`respond_sso` needs the original `Received<AuthnRequest>`. You can clone it and share it across threads, but you cannot serialize it. Keep the chosen response binding with the request.

- **One process.** Store the request under a random ID carried in a cookie. Remove it when you answer. Route the whole login to that process. A restart loses pending logins.
- **Several nodes.** Store the binding, receipt time, and raw query or all decoded form fields in a server-side session. After login, take the record once and call `receive_sso` again.

Use `ReplayPolicy::NoCache` only for the second call with trusted server-side data. Never accept the stored time or fields from the browser. The first call already cached the signed request ID, so reusing the cache returns `SamlError::ReplayDetected`.

Keep the same validation settings and original receipt time so a slow login does not exceed the request age limit. This example uses POST in both directions.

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

The second call checks the current SP descriptor. [Return a refusal](#receive-a-request-or-return-a-refusal) for `SamlError::AuthnRequestRefused`. For other errors, such as a key missing after metadata refresh, show a local error.

## Encrypted assertions

The IdP signs POST and Artifact responses. SimpleSign uses a detached signature. `IdentityProvider::issue_artifact` stores your XML without signing it.

If SP metadata sets `WantAssertionsSigned` to `true` or `1`, the IdP also signs each assertion before encryption. The response signature covers the ciphertext, as Approved Errata 05 E93 recommends for CBC.

Choose what to encrypt for all SPs or for one response.

| Encrypt | `XmlEncryptionPolicy` setting | After `respond_login` or `initiate_login` |
| --- | --- | --- |
| Assertion | `assertions` = `AssertionEncryptionPolicy::EncryptAssertions` | `.require_encrypted_assertion()` |
| Subject identifier | `identifiers` = `IdentifierEncryptionPolicy::EncryptIdentifiers` | `.require_encrypted_id()` |

Chain both calls for an `EncryptedID` inside an `EncryptedAssertion`. Finish with `.post()`, `.simple_sign()`, or `.artifact(delivery, store)`.

If `NameIDPolicy` requests `encrypted`, supply the identifier in its actual format. The IdP encrypts it with the SP key. Per-response requirements add to the IdP policy and `NameIDPolicy`. Without a usable key, send `SsoOutcome::Failure`. Never retry with weaker requirements.

## Attributes and name identifiers

Read `request.message().name_id_policy()` and supply the requested standard format. Apply `SPNameQualifier` with `with_sp_name_qualifier`. If the request combines `entity` with `SPNameQualifier`, return a failure because entity identifiers cannot have qualifiers.

### Release attributes to an SP

Configure each allowed field's `Name` and `NameFormat` per SP. Pass only those fields to `SsoAssertion::attributes`. Omit unmapped fields and send no attributes to an unlisted SP.

Use `AttributeNameFormat::text` to set the format for text values. Use `Attribute::text` to omit `NameFormat`, which means `Unspecified`. For other value types, set the format with `with_name_format`. A `Basic` name must be an XML name. `with_friendly_name` adds a label such as `mail`. The SP still uses `Name` and `NameFormat` to identify the attribute.

```rust
# use std::time::SystemTime;
# use saml_rs::{
#     Attribute, AttributeNameFormat, Attributes, AuthnRequest, IdentityProvider, NameId,
#     Received, RespondSso, SpDescriptor, SsoAssertion,
# };
# fn respond(
#     idp: IdentityProvider,
#     sp: SpDescriptor,
#     request: Received<AuthnRequest>,
#     name_id: NameId,
#     authenticated_at: SystemTime,
# ) -> Result<(), Box<dyn std::error::Error>> {
let mail = Attribute::from_inet_org_person_text("mail", ["alice@example.com"])
    .ok_or("unknown inetOrgPerson name")?;
let attributes = Attributes::new([
    mail.with_friendly_name("mail"),
    AttributeNameFormat::Basic.text("eduPersonAffiliation", ["member", "staff"]),
]);

let response = idp.respond_sso(
    &sp,
    &request,
    SsoAssertion::new(name_id, authenticated_at).attributes(attributes),
    RespondSso::post(),
)?;
# Ok(()) }
```

`Attribute::from_inet_org_person_text` maps `mail` to `urn:oid:0.9.2342.19200300.100.1.3` with the URI format.
Local names are case-sensitive. Unknown names return `None`.

Use `Attribute::new` for mixed values.
If the service provider distinguishes a null value from empty text, call
`SsoAssertion::allow_null_attribute_values()` on that assertion. The IdP
then writes `AttributeValue::Null` as an empty element with `xsi:nil="true"`.
By default, a null value stops issuance. An empty string still produces one
empty element, and `Attribute::new("role", [])` produces no value elements.

### Issue LDAP directory values

The `inetOrgPerson` helper maps names only. If the SP expects the X.500/LDAP
profile, use the OID URN and choose the constructor by LDAP syntax.

```rust
# use saml_rs::{Attribute, Attributes, SamlError};
# fn issue(jpeg: &[u8]) -> Result<Attributes, SamlError> {
let given = Attribute::ldap_text("urn:oid:2.5.4.42", ["Steven"])?
    .with_friendly_name("givenName");
let photo = Attribute::ldap_binary("urn:oid:0.9.2342.19200300.100.1.60", [jpeg])?;
Ok(Attributes::new([given, photo]))
# }
```

Pass the result to `SsoAssertion::attributes`. Both constructors set the URI
name format and `x500:Encoding="LDAP"` on the attribute. Supply UTF-8 text
in its LDAP form for string syntaxes. For other syntaxes, pass raw bytes
without the LDAP OCTET STRING wrapper. The writer encodes them once as
`xs:base64Binary`.

### Read the SP's requested attributes

Authenticate the metadata first. Treat unsigned requests as advice and enforce your release policy even for `isRequired` attributes.

Resolve `AttributeConsumingServiceIndex` on the same peer and binding you will use to answer. The lookup uses the role that publishes the response endpoint. If you change bindings, select the service and filter the attributes again.

```rust
# use saml_rs::{AuthnRequest, IdentityProvider, Received, SamlError, SpDescriptor, SsoResponseBinding};
# fn requested(idp: &IdentityProvider, sp: &SpDescriptor, request: &Received<AuthnRequest>) -> Result<(), SamlError> {
use saml_rs::metadata::AttributeConsumingServiceSelection as Selection;

let app = idp.service_provider(sp);
let selection = app.attribute_consuming_service(request, SsoResponseBinding::Post)?;
if let Selection::Requested(service) | Selection::Default(service) = &selection {
    let requires_mail = service.requested_by_name("mail")
        .any(|request| request.is_required == Some(true));
}
# Ok(()) }
```

This example uses the default only when the SP omits the index. For `UnknownIndex`, inspect the index and optional fallback service or consult another trusted mapping.

Use `service.requested_attributes` for the full list. `requested_by_name` matches the exact `Name` across formats and ignores `FriendlyName`. Check every declaration because a later one can require a specific value.

### Limit authorized text values to the service's requests

Choose the values you authorize for the recipient before filtering. Here the library may receive a role and an email address. The archive may receive only a role, even if both services request both attributes. An unknown SP gets no values.

```rust
# use saml_rs::{Attribute, Attributes, SpDescriptor};
# use saml_rs::metadata::AttributeConsumingService;
# fn release(sp: &SpDescriptor, service: &AttributeConsumingService, role: &str, mail: &str) -> Option<Attributes> {
let role = Attribute::text("role", [role]);
let authorized = match sp.entity_id().as_str() {
    "https://library.example.org" => vec![role, Attribute::text("mail", [mail])],
    "https://archive.example.org" => vec![role],
    _ => vec![],
};
service.filter_text_attributes(authorized)
# }
```

On `Some(attributes)`, pass `attributes` to `SsoAssertion::attributes`. On `None`, decline the login with `app.respond_login(request, SsoOutcome::request_denied()).post()?` because a required request has no authorized match. If only optional requests go unmatched, the result can be empty.

Use this filter only when exact text comparison is enough. It drops non-text values and ignores XML types. Without the filter, the IdP sends the attributes you supply.

### Apply federation release rules

Trust entity categories only when the metadata source can vouch for them. An SP can claim any category in its own metadata. Import a signed federation aggregate with `MetadataAggregate::from_signed_metadata(xml, pins, limits)`. Obtain the federation's signing certificates independently. Use `MetadataTrustPolicy::Unverified` only after authenticating the aggregate through another channel.

For REFEDS Research and Scholarship, put the attribute names your federation allows in `bundle`.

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

For an aggregate such as eduGAIN, compare `sp.registration_authority()?` exactly with the trusted federation identifier before applying its rules. The same metadata trust requirement applies. `MetadataTrustPolicy::RequireRegistrationAuthoritySignature` checks the signer without reading this value.

### Issue `subject-id` and `pairwise-id`

Use `uniqueID@scope` syntax. `try_new` validates the syntax. The IdP rejects mixed case in the unique ID and, by default, uppercase ASCII in the scope.

```rust
# use saml_rs::{Attribute, Attributes, PairwiseId, SamlError, SubjectId};
# fn identify(unique_id: &str) -> Result<(), SamlError> {
let attributes = Attributes::new([
    Attribute::from(SubjectId::try_new("idm123456789@example.com")?),
    Attribute::from(PairwiseId::try_new(format!("{unique_id}@example.com"))?),
]);
# Ok(()) }
```

Keep `pairwise-id` stable for each subject and SP. Use a different value for every other SP. See `PairwiseId` for a derivation example.

Read `subject-id:req` with `sp.entity_attributes()?.subject_id_requirement()?`. This check is mandatory for saml2int IdPs. If you cannot meet the requirement, omit the identifier or return a failure.

Publish scopes with `IdpConfigBuilder::scopes`. For saml2int, list each `MetadataScope` with `regexp: false`. See [IdP scope declarations](../reference/conformance/metadata-and-replay.md#idp-scope-declarations).

For a scope such as `UGent.be`, call `IdpConfigBuilder::allow_uppercase_scopes()`. Match the case in metadata and identifiers such as `alice@UGent.be`. SPs compare literal scopes case-sensitively.

### Generate transient and persistent identifiers

Use `NameId::generate_transient()` for a fresh opaque value. For a persistent ID, follow these steps.

1. Call `NameId::generate_persistent()` once per principal and SP.
2. Enforce uniqueness on that pair in storage. If concurrent logins race, issue the stored value.
3. Reuse it with `NameId::persistent(stored)`. Never assign it to another principal.

The IdP rejects transient and persistent values over 256 characters at issuance, even with `NameId::new` and `with_format`. See [SAML-defined identifiers](../reference/conformance/identifiers.md).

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

Prefer `pairwise-id` for new integrations. If the SP still requires `eduPersonTargetedID`, put a persistent `NameID` inside `AttributeValue`. Shibboleth SP 3 reads only this form.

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

To preserve existing account links when you change IdPs, follow these steps.

1. Copy each value from the old identity provider into your store, keyed by principal and service provider. [PySAML2 7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/eptid.py) keeps them in its `edu_person_targeted_id` database under `<SP entity ID>__<user ID>`, and each value is `<IdP entity ID>!<SP entity ID>!<hex digest>`. Send the value unchanged.
2. Send the same `Format` and qualifiers that the old identity provider sent. PySAML2 sends the persistent format and no qualifiers by default, so build the `NameId` with `NameId::persistent(stored_value)` and add no qualifier. A service provider that compares the whole `NameID` then sees the identifier it stored. [Shibboleth SP 3.5.0](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/shibsp/attribute/NameIDAttributeDecoder.cpp) keys an account on `NameQualifier!SPNameQualifier!value` and, with its default attribute map, fills a missing qualifier with the entity IDs.
3. Keep the identity provider's entity ID, because Shibboleth SP puts it in that key.
4. Send `pairwise-id` in the same assertion, so that each service provider can map its accounts to `pairwise-id` before it stops reading `eduPersonTargetedID`.

## Discovery cookie

After authentication, create the `_saml_idp` cookie and write the header yourself. `respond_sso` omits the header. The SP can [suggest a provider](service-provider-sso.md#choose-an-identity-provider) from the cookie.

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

See the [service provider flow](service-provider-sso.md) or run the [logout example](https://github.com/salasebas/saml-rs/blob/main/examples/slo.rs).
