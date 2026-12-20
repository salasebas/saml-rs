# Issue a login as an identity provider

## Calls

Obtain the service provider's metadata signing certificate independently.
Configure the IdP with its own signing credentials and public login URL.

```rust
use saml_rs::{
	CertificatePem, Credentials, EndpointUrl, IdentityProvider, SamlError, SpDescriptor,
	SsoEndpoint, SsoRequestBinding,
};

fn setup(keys: Credentials, xml: &str, pins: &[CertificatePem])
	-> Result<(IdentityProvider, SpDescriptor, EndpointUrl), SamlError>
{
	let url = EndpointUrl::try_new("https://idp.example.com/sso")?;
	let idp = IdentityProvider::builder("https://idp.example.com/metadata")
		.credentials(keys)
		.sso_endpoint(SsoEndpoint::new(SsoRequestBinding::Post, url.clone()))
		.build()?;
	let sp = SpDescriptor::from_signed_metadata("https://sp.example.com/metadata", xml, pins)?;
	Ok((idp, sp, url))
}
```

1. Pass `idp.service_provider(&sp)` and the configured URL to the
   [POST handler](../../README.md#issue-a-login-on-main). Preserve duplicate fields.
   If you allow unsigned requests, check `request.authentication()` before trusting any contents.
2. [Check the request](#decide-whether-to-authenticate) and authenticate the user.
   Pass the original authentication time to `SsoAssertion::new` even on session reuse.
   `NameId::email_address` sets the format without verifying ownership.
3. [Release authorized attributes](#release-attributes-to-an-sp). The [paired SP](service-provider-sso.md#calls)
   expects one nonempty Basic `mail` and optional Basic `role` values.
4. Return the HTML form with all response headers. If your content security
   policy blocks inline scripts, add `PostForm::AUTO_SUBMIT_SCRIPT_HASH` to
   `script-src`. The IdP echoes `RelayState`. Set it only if absent.

For an SP that accepts unsolicited logins, call `app.initiate_login(assertion).post()?`
after authentication. Use `respond_login` whenever you received a request.

### Reject replays

The README accepts requests up to five minutes old plus five minutes of
default skew. Use `.clock_skew(ClockSkew::strict())` to remove the tolerance.

Use `InMemoryReplayCache` for one process. For a shared store, implement
`ReplayCache::check_and_store_live`. In one transaction reject expired
deadlines and duplicates, then store the authenticated request ID until
the deadline. Return `SamlError::replay_expired()` when the store clock reaches
the deadline. The default implementation returns `Unsupported`.

## Choose a binding

Register each URL on the builder. Pass the configured public URL to
`.recipient_endpoint()` to avoid `RecipientEndpointAmbiguous` when routes share a binding.

| Register | Pass to `app.receive_login(max_age)` |
| --- | --- |
| `.sso_post(url)` | `.post(fields, cache)?` with every decoded field |
| `.sso_redirect(url)` | `.redirect(query, cache)?` with the raw query |
| `.sso_simple_sign(url)` | `.simple_sign(fields, cache)?` even without a signature on a dedicated route |

Web adapters need distinct POST and SimpleSign paths. Enable SimpleSign
responses separately with `Idp::allow_simple_sign_responses()`. Check for a
SimpleSign ACS before calling `.simple_sign()?`. If your own handler shares
a URL, select SimpleSign when `Signature` is present, even if empty.
`SigAlg` alone is insufficient. Never retry failed verification as POST.

For [Artifact](../conformance/web-browser-sso-artifact.md), register
`.artifact_resolution_service(service)` and use its index in the delivery settings.
Check for an Artifact ACS and call `app.respond_login(&request, assertion).artifact(delivery, store)?`.
At [resolution](../conformance/artifact-resolution.md), use the actual channel
protection and handler URL with `app.answer_artifact_resolve`. Authenticate
and authorize the SP. An issuer alone cannot establish identity.

## Share a login URL across service providers

Use `idp.receive_login(max_age).resolve_with(|issuer| trusted.get(issuer))`
with a local descriptor map. Never fetch metadata from the unverified issuer.
Call `.recipient_endpoint(login_url).inbound(input, cache)?`.
Keep the selected descriptor with the request. Retain it in the lookup
closure too if you need to return refusals. For custom replay retention,
use `receive_sso_with_resolver`.

## Receive a request or return a refusal

- On `SamlError::AuthnRequestRefused`, return the original refusal through
  the same trusted peer with `app.respond_login_refusal(&refusal).post()?`
  if the SP accepts POST. Never copy a destination from the request.
- For other errors or failed delivery, show a local error.
- To deny an accepted request, use `SsoOutcome::request_denied()` or
  `SsoOutcome::Failure` with a non-success status. Include only a
  `status_message` safe for the browser and SP. Error responses can omit
  signatures and `InResponseTo`. Use them only for diagnostics.

## Decide whether to authenticate

Check `app.sso_assertion_location(request, SsoResponseBinding::Post)`
before login. The request can constrain the assertion consumer service
by binding, index, or URL. Try another binding only during this check.
Stop locally if all checks fail.

Authenticate only for `SsoAssertionLocation::Published`. Keep the binding
for the reply. For an unpublished selection, send a requester error to the
trusted default ACS. Use `UnsupportedBinding` for an unpublished protocol
binding. If the ACS is missing or issuance fails, stop locally.

### Apply the authentication requirements

Read `request.message()` before showing a page or reusing a session.

- If `requires_fresh_authentication()` is true, authenticate again.
  If `passive()` is `Some(IsPassive::Required)`, avoid interaction.
  Together these require fresh authentication without a prompt. Return
  `NoPassive` if interaction is necessary.
- Check `requested_authn_context()` in preference order, including on reuse.
  For `Exact`, supply a requested reference to `SsoAssertion::authn_context`.
  For `Minimum`, `Better`, or `Maximum`, configure `IdpConfigBuilder::authn_context_strengths`
  or enforce the comparison yourself. For `Maximum`, choose the strongest passing method.
- Before reuse, call `strengths.satisfies(requested, &context)`. For a class
  and declaration, pass `AuthnContextCandidate::with_declaration(&class, &declaration)?`.
  Check local session policy separately. Return `NoAuthnContext` if no method qualifies.

When proxying, preserve trusted upstream authorities in order with
`.authenticating_authorities(trusted_authorities)?`. Append the IdP you
contacted with `.authenticating_authority(upstream_idp)`.

## Keep the request while the user signs in

Keep the binding and `Received<AuthnRequest>` under a random browser session ID.
Take the record once. The request supports cloning across threads but
cannot be serialized. A restart loses in-memory records.

Across nodes, first validate with `receive_sso` and a shared replay cache.
Store the binding, original receipt time, and raw query or all decoded pairs
server-side. After login, take the record once and repeat `receive_sso`
with the same settings and receipt time against current metadata.
Use `ReplayPolicy::NoCache` only for this second check of trusted stored
data. The first call already cached the signed ID. Never take the time or
fields for this second check from the browser. Handle [refusals](#receive-a-request-or-return-a-refusal)
again, including after metadata refresh.

## Encrypted assertions

The IdP signs POST and Artifact responses and uses detached signatures
for SimpleSign. `issue_artifact` stores caller-supplied XML without signing.
When SP metadata requires signed assertions, the IdP signs them before
encryption. The response signature covers the ciphertext.

Set `XmlEncryptionPolicy` globally or chain `.require_encrypted_assertion()`
and `.require_encrypted_id()` as needed after `respond_login` or `initiate_login`.
Per-response requirements add to policy. For an encrypted `NameIDPolicy`,
supply the real identifier format. Without a usable key, send a failure.
Never retry with weaker requirements.

## Attributes and name identifiers

Check `request.message().name_id_policy()`. Supply the requested format and
apply `SPNameQualifier` with `with_sp_name_qualifier`. Refuse a request
that combines the entity format with a qualifier.

### Release attributes to an SP

Allowlist each `Name` and `NameFormat` per SP. Send nothing to an unlisted SP.
Use `AttributeNameFormat::text` for formatted text or `Attribute::text` for
unspecified format. Basic names must be XML names. `FriendlyName` is a label.

For mixed values use `Attribute::new`. Enable `.allow_null_attribute_values()`
only if the SP distinguishes null from empty text. Otherwise null stops issuance.
An empty string writes one empty value. An empty list writes no values.

For [LDAP](../conformance/identifiers.md#ldap-directory-values), use the OID
URN with `Attribute::ldap_text` for UTF-8 LDAP strings or `ldap_binary` for
raw bytes without the OCTET STRING wrapper. `from_inet_org_person_text`
maps case-sensitive names only.

### Read the SP's requested attributes

Authenticate metadata first. Resolve `app.attribute_consuming_service(request, binding)?`
again if you change the response binding. For `UnknownIndex`, check the
fallback or another trusted mapping. Review all matching declarations.
`requested_by_name` ignores format and friendly name. Treat unsigned requests
as advice. Even required fields need authorization.

```rust
use saml_rs::{Attribute, Attributes, SpDescriptor};
use saml_rs::metadata::AttributeConsumingService;

fn release(sp: &SpDescriptor, service: &AttributeConsumingService, role: &str, mail: &str)
	-> Option<Attributes>
{
	let role = Attribute::text("role", [role]);
	let authorized = match sp.entity_id().as_str() {
		"https://library.example.org" => vec![role, Attribute::text("mail", [mail])],
		"https://archive.example.org" => vec![role],
		_ => vec![],
	};
	service.filter_text_attributes(authorized)
}
```

This filter compares exact text, drops non-text values, and ignores XML types.
On `None`, deny login because a required request has no authorized match.
Pass the returned attributes to `SsoAssertion::attributes`. Optional matches can be empty.

### Apply federation release rules

An SP can claim any category. Use `MetadataAggregate::from_signed_metadata`
with independently pinned federation certificates. Use `Unverified` only
after authenticating the aggregate elsewhere. For REFEDS Research and
Scholarship, check `sp.entity_attributes()?.entity_categories()` for
`http://refeds.org/category/research-and-scholarship` and release only
the federation's allowed bundle. For aggregates spanning federations, compare
`sp.registration_authority()?` exactly with the trusted identifier.
`RequireRegistrationAuthoritySignature` checks the signer separately.

### Issue `subject-id` and `pairwise-id`

Use `SubjectId::try_new` or `PairwiseId::try_new` with `uniqueID@scope`.
Avoid mixed case in the unique ID and uppercase ASCII in the scope.
Use a stable pairwise value per subject and SP, distinct across SPs.

For saml2int, read `sp.entity_attributes()?.subject_id_requirement()?`.
If you cannot meet it, omit the identifier or refuse login.
[Publish literal scopes](../conformance/metadata-and-replay.md#idp-scope-declarations)
with `IdpConfigBuilder::scopes` and `regexp: false`. For uppercase scopes,
enable `allow_uppercase_scopes()` and match the published spelling exactly.

### Generate transient and persistent identifiers

Use `NameId::generate_transient()` for a fresh opaque value. For a persistent ID, follow these steps.

1. Call `NameId::generate_persistent()` once per principal and SP.
2. Enforce uniqueness on that pair in storage. If concurrent logins race, issue the stored value.
3. Reuse it with `NameId::persistent(stored)`. Never assign it to another principal.

The IdP rejects transient and persistent values over 256 characters at issuance, even with `NameId::new` and `with_format`. See [SAML-defined identifiers](../conformance/identifiers.md).

### Keep persistent identifiers when you replace Shibboleth IdP

Before you switch issuers or retire the old generator, record which identifier each SP uses to find an account. [Shibboleth SP 3.6.1's attribute map](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/configs/attribute-map.xml#L44-L52) calls both the subject's persistent `NameID` and the `NameID` inside `eduPersonTargetedID` by the local name `persistent-id`. Capture each separately. They can have different values and qualifiers.

For each source, index the mapping by a permanent principal ID, the issuing IdP entity ID, and the SP or affiliation entity ID. Check the [Shibboleth IdP 5.3.0 generator configuration](https://codeberg.org/Shibboleth/java-identity-provider/src/tag/5.3.0/idp-conf-impl/src/main/resources/net/shibboleth/idp/conf/saml-nameid-system.xml#L27-L91) and your local overrides.

- For stored IDs, export the active rows. In the default `shibpid` table, match `localEntity`, `peerEntity`, and `localId` to the issuer, recipient, and source attribute. Verify the principal against your directory. Preserve `persistentId` and any `peerProvidedId`. Keep deactivated IDs reserved. A stored ID can start as a computed value, so prefer the current row over a fresh computation.
- For computed IDs, run the old generator for every existing principal and recipient and save the outputs. Use the original source attribute, entity IDs, salt selection, exceptions, digest, and encoding. If you cannot enumerate every pair, keep the old lookup available until you can distinguish a new account from a missing mapping.

Freeze changes during the export or replay changes through the switch. Check that each active key has one value and that no value identifies two principals for the same issuer and recipient. Stop on conflicts or missing links. Generate a new value only for a confirmed new mapping.

Rebuild each persistent `NameID` with `NameId::persistent`. Preserve case and the original qualifier presence where [Core §8.3.7](../conformance/identifiers.md#issued-name-identifiers) permits it.

- Set `with_name_qualifier` to the original creator. You can omit it only when the context identifies that creator. If a different IdP now issues the assertion, name the original creator explicitly.
- Set `with_sp_name_qualifier` to the original SP or affiliation. Omit it only for a message solely for the SP it would name.
- Use `with_sp_provided_id` for the latest alternative ID the SP or affiliation registered. Omit it if there is none.

Before issuing a shared persistent identifier, verify that the requesting SP belongs to the named affiliation. If you cannot establish membership, pass `SsoOutcome::Failure`. The crate does not check membership.

Before switching traffic, compare each old identifier with its replacement and [check the SP's account lookup](service-provider-sso.md#check-account-links-before-you-replace-shibboleth-sp). If the issuer or qualifiers change, agree on an explicit account mapping with the SP first.

### Send `eduPersonTargetedID`

Prefer `pairwise-id` for new integrations. If the SP still requires `eduPersonTargetedID`, put a persistent `NameID` inside `AttributeValue`. Shibboleth SP 3 reads only this form.

```rust
use saml_rs::{Attribute, AttributeNameFormat, AttributeValue, NameId, SamlError};

fn targeted_id(stored_value: String, sp_entity_id: &str) -> Result<Attribute, SamlError> {
	let targeted_id = NameId::persistent(stored_value)?
	    .with_name_qualifier("https://idp.example.org/idp")
	    .with_sp_name_qualifier(sp_entity_id);
	let eptid = Attribute::new(
	    "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
	    [AttributeValue::from(targeted_id)],
	)
	.with_name_format(AttributeNameFormat::Uri)
	.with_friendly_name("eduPersonTargetedID");
	Ok(eptid)
}
```

For a new principal, create the value with `NameId::generate_persistent()` and store it for that principal and service provider.

To preserve existing account links when you change IdPs, follow these steps.

1. Copy each value from the old identity provider into your store, keyed by principal and service provider. [PySAML2 7.5.5](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/eptid.py) keeps them in its `edu_person_targeted_id` database under `<SP entity ID>__<user ID>`, and each value is `<IdP entity ID>!<SP entity ID>!<hex digest>`. Send the value unchanged.
2. Send the same `Format` and qualifiers that the old identity provider sent. PySAML2 sends the persistent format and no qualifiers by default, so build the `NameId` with `NameId::persistent(stored_value)` and add no qualifier. A service provider that compares the whole `NameID` then sees the identifier it stored. [Shibboleth SP 3.5.0](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/shibsp/attribute/NameIDAttributeDecoder.cpp) keys an account on `NameQualifier!SPNameQualifier!value` and, with its default attribute map, fills a missing qualifier with the entity IDs.
3. Keep the identity provider's entity ID, because Shibboleth SP puts it in that key.
4. Send `pairwise-id` in the same assertion, so that each service provider can map its accounts to `pairwise-id` before it stops reading `eduPersonTargetedID`.

## Discovery cookie

After authentication, create the [discovery cookie](../conformance/identity-provider-discovery.md)
with `idp.common_domain_cookie(RememberIdentityProvider::new("example.org", CommonDomainCookieLifetime::Session))?`.
Pass the common domain without a leading period. Write the header yourself.
The SP can [suggest a provider](service-provider-sso.md#choose-an-identity-provider)
from the cookie.
