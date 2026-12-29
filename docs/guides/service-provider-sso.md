# Accept a login as a service provider

## Calls

Start with the [POST handlers](../../README.md#accept-a-login-on-main).
Pin the identity provider's metadata signing certificate independently.
Use the same trusted IdP for both handlers. To test against Entra ID,
Okta, or Google Workspace, follow the [Axum walkthrough](../../examples/axum-sp/hosted.md).

1. Choose a request binding from the IdP's `SingleSignOnService` endpoints.
   Use `.require_https()` to prevent fallback to HTTP.
2. Save the pending request before sending the form or redirect. Send all
   outbound headers and leave `started.outbound.redirect_url()?` unchanged.
3. At the assertion consumer service (ACS), [restore the request](#restore-the-pending-request)
   and verify the response with a shared replay cache.
4. [Identify the account](#identify-the-account) before issuing a local session.

To test a redirect, pass the complete `Location` to
[`TestIdp::respond_to_redirect`](../../crates/saml-rs-test/README.md).
This checks the destination and fixed query parameters. Submit the form with
the pending cookie and check access to a protected route.

### Restore the pending request

Treat `input.unverified_relay_state()?` only as a lookup key. Never use it
as an identity or return URL. Check the [browser cookie](../../examples/axum-sp/src/handlers.rs)
before atomically taking the live record. Authenticate any browser-held
[snapshot](features.md#serialize-pending-snapshots-with-serde) before use.
Pass the same input to `finish_login`.

Share a cache across all nodes that accept logins from one IdP. Give each
IdP its own cache, so that one IdP cannot fill the cache of another. Record
identifiers atomically. Require a cache for POST and SimpleSign forms without a detached signature.
Stop on duplicates or storage errors. See [replay rules](../conformance/metadata-and-replay.md).

### Accept an IdP-initiated login

Reserve a route for `provider.accept_unsolicited_login().post(fields, cache)?`.
Never retry a failed login there. The SP expects the default ACS for that binding.
On a shared POST route, use [issuer lookup](../conformance/README.md#login-with-issuer-lookup)
only against trusted descriptors. Never fetch metadata from an issuer URL.
Select the IdP first for SimpleSign, Artifact, or [outstanding logout checks](single-logout.md).

## Choose the request binding and the response ACS

Use `provider.login()` for one request or `sp.start_sso(&idp, options)?`
for reusable `StartSso` options. Finish with `.post()`, `.redirect()`, or
`.simple_sign()`. Use POST for signed XML extensions. To prevent proxying,
set `Scoping::proxy_count` to `Some(0)` and pass the scope to `.scoping()`.

POST is the default response binding even for Redirect requests.
Each `.acs_post(url)` replaces the previous URL. Use `.acs_endpoint()` to
append endpoints in preference order and `.with_default()` to override the first eligible ACS.

- Use `.acs_index(index)` to replace both the URL and binding on the wire.
  Unknown indexes cause `MissingMetadata` and conflicting bindings cause `Invalid`.
- To send just the binding, omit the index and call `.omit_acs_url()`.
  The pending request keeps the local default. If routes grant different
  access, check the pending ACS against the handler URL before accepting login.
- Publish attribute sets with `.attribute_consuming_service(service)`.
  Request one with `.attribute_consuming_service_index(index)`.

### Set authentication requirements

Use `.force_authentication()` for fresh authentication and `.passive()` to
prevent prompts. Together they require fresh authentication without interaction.
Check `authn_instant()` on accepted statements to enforce an age limit.

`.requested_authn_context()` only asks. To enforce an exact match, upgrade
all readers of stored requests first. If both parties support REFEDS MFA,
require it as follows.

```rust
use saml_rs::{
	AuthnContextComparison, AuthnContextReference, AuthnRequest, IdentityProviderPeer,
	RelayState, RequestedAuthnContext, SamlError, Started,
};

fn require_mfa(idp: IdentityProviderPeer<'_>, state: RelayState)
	-> Result<Started<AuthnRequest>, SamlError>
{
	let mfa = AuthnContextReference::class("https://refeds.org/profile/mfa")?;
	let required = RequestedAuthnContext::try_new(AuthnContextComparison::Exact, [mfa])?;
	idp.login().relay_state(state).require_exact_authn_context(required).redirect()
}
```

`finish_login` returns `AuthnContextMismatch` if no validated statement in
the selected assertion matches. Read the class and session index from the
same `authn_statements()` entry. A declaration can omit the class.

### Request a specific account or identifier format

`.require_subject(stored.clone())` sends a stable `NameId` in plaintext,
exposes it in Redirect URLs, and omits `NameIDPolicy`. A missing or different
identifier in the assertion causes `ProtocolProfile`.

Otherwise call `IdpDescriptor::select_name_id_format` in preference order.
Pass the selected format first to `SpConfigBuilder::name_id_format`.
The builder requests the first format. Handle `NoMatch` separately from
`NotAdvertised`, which means the IdP lists no formats.

For [saml2int](../conformance/web-browser-sso-generation.md#application-duties),
use `.omit_name_id_policy()` unless you need `.sp_name_qualifier(affiliation)`.
If you send the policy, omit the format and keep `AllowCreate`.

## Receive POST and SimpleSign forms

Pass the receiving route's configured public URL to `.recipient_endpoint()`.
Otherwise `finish_login` uses the pending ACS. To disable the default five
minutes of skew, call `.clock_skew(ClockSkew::strict())`.

Keep all decoded pairs, including duplicates. On a dedicated SimpleSign route,
always use SimpleSign. On a shared route, check both the saved binding and
the presence of `Signature`, even if empty.

```rust
use saml_rs::{Inbound, PendingAuthnRequest, SsoResponse, SsoResponseBinding};

fn response(pending: &PendingAuthnRequest, pairs: Vec<(String, String)>) -> Inbound<SsoResponse> {
	if pending.acs().binding() == SsoResponseBinding::SimpleSign
		|| pairs.iter().any(|(name, _)| name == "Signature")
	{
		Inbound::simple_sign_pairs(pairs)
	} else {
		Inbound::post_pairs(pairs)
	}
}
```

Without `Signature`, POST signature rules apply at the SimpleSign destination.
Never retry a refusal as POST. Stop on `UnsupportedBinding` or `StatusNotSuccess`.
For [signature checks](validation-presets.md), distinguish embedded
`verified_xml_signatures()` from the detached `binding_signature_algorithm_uri()`.

## Resolve an HTTP-Artifact response

Publish `AcsEndpoint::artifact` and request `.response_binding(SsoResponseBinding::Artifact)`.
Read `DeliveredArtifact::from_query` or `from_form`. Call
`provider.resolve_artifact(delivered.artifact(), retention)` with retention
longer than the IdP's artifact lifetime. Describe the actual connection
with `SoapChannel`. Use `.soap(channel, artifact_cache)?` for mutually authenticated,
confidential transport with integrity or `.signed_soap(channel, artifact_cache)?`
for a signed request over a confidential channel. Send `resolution.request()`
to the configured IdP. Pass `resolution.finish(&envelope)?` as the message
to `provider.finish_login(pending).artifact(delivered, message, login_cache)?`.
Keep the two replay caches separate, each with its own capacity. The IdP has
not confirmed an artifact when `artifact_cache` records it, so forged artifacts
can fill that cache. They must not block logins by other bindings.
See [resolution checks](../conformance/artifact-resolution.md).

## Identify the account

Check `session.is_one_time_use()` before storing any assertion data. If it
returns `true`, [use the assertion immediately](../conformance/metadata-and-replay.md#onetimeuse-application-duties).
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

### Verify scoped identifiers

Before account lookup, call `session.check_attribute_scopes()` with the
attribute names and issuer policy. Check literal scopes case-sensitively
before normalization. Require presence separately. Use an explicit allowlist
or pin the registration authority's certificate independently and import
with `RequireRegistrationAuthoritySignature` before using
`AttributeScopePolicy::RegistrationAuthority`. See [scoped attributes](../conformance/web-browser-sso-acceptance.md#scoped-attributes).

## Map attribute names to your fields

Load the mapping by issuer. Select `session.attributes().in_format(&format)`
and the exact SAML `Name` as in the [SSO example](../../examples/sso.rs).
Reject missing required fields and ambiguous aliases. Ignore unmapped names.
Neither `by_name` nor `first_value` checks format. Use `FriendlyName` only for display.

| Method | What to check |
| --- | --- |
| `require_text` | Requires one text value. Reject empty mail separately. |
| `single_text` | Requires one text value if present. |
| `text_values` | Rejects non-text values. Distinguish missing roles from an empty list. |
| `get` | Match omitted format as `Unspecified`. Check each value for text, null, a nested identifier, or structured XML. |

Treat `xsi:type` only as a decoding hint. For Shibboleth, `inet_org_person_name()`
maps known URI names to labels. For [LDAP](../conformance/identifiers.md#ldap-directory-values),
use `ldap_text_values()` or `ldap_binary_values()` according to directory syntax.
Generic text readers leave photos Base64-encoded. Validate directory syntax
and use the LDAP constructors to reissue values.

## Cap the application session

Use the earliest `session.session_not_on_or_after()` deadline when present,
without adding skew. Require login again at or after that time, even before
creating a session. `session.not_on_or_after()` applies to assertion conditions.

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

If you migrate to a [subject identifier attribute](../conformance/identifiers.md#subject-identifier-attributes), link it to the existing account while you can still verify the old identifier. Select the required kind in the issuer's configuration. Reject a missing required value. Never switch kinds because one is absent.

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
`EndpointUrl::try_new` require an absolute HTTP or HTTPS URL without control
characters or surrounding whitespace.

For example, `/acs` returns `SamlError::Invalid`. Use `https://sp.example.com/acs`.

### The SP lacks a signing key

With the default signature algorithm, signing every request requires the SP's certificate
and private key. Without a crypto provider, the builder returns
`SamlError::Unsupported` before it checks the key.

With `AuthnRequestSigningPolicy::Sign`, a missing key causes
`SamlError::MissingKey` at build time.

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
3. Refresh trusted metadata and start a new login. Keep destination validation enabled and send the [Redirect URL](../conformance/browser-bindings.md#redirect-endpoint-query-policies) unchanged.

## Choose an identity provider

Verify remote metadata and refresh MDQ records separately. Apply the tenant
allowlist to `peers.unexpired_idp_descriptors(now)` and recheck at login.
The iterator includes entries without deadlines. Use `require_root_valid_until`
at import if the federation requires one.

In the [discovery example](../../examples/discovery.rs), only locally pinned
metadata uses `Unverified`. Pass all raw `_saml_idp` values to
`sp.suggested_idp_from_cookie(values, &peers)` or skip suggestions if the
framework merges duplicates. Sibling hosts can influence the cookie.
Always ask the user to choose.

Bind the GET callback to pending discovery in the browser session.
Pass the raw query to `sp.discovered_idp`. On cancellation or invalid
selection, offer a retry link to avoid a redirect loop.
