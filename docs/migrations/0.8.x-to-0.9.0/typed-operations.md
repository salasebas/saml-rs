# Upgrade typed operation options and name identifier management code

[How to upgrade from 0.8 to 0.9](README.md)

This guide covers typed API callers of `saml-rs`, `opensaml`, `samlify`, and
`samlet` that set SSO, Single Logout, or name identifier management options,
manage name identifiers over SOAP, or build the Identity Provider Discovery
cookie. Apply the sections that match your integration. Enhanced Client/Proxy
login is removed, as [Remove Enhanced Client/Proxy SSO](ecp-removal.md) says.

If you used `StartSso::require_exact_authn_context()`,
[pass the requested context directly](sso-results-and-identities.md#require-an-exact-authentication-context).

## Rename the shared option setters

**Affects:** callers of the setters in the table below.

**Before:** each flow named the same option after itself, and the passive
setter used the `is_` prefix of a `bool` getter.

**Now:** one name per option. Producer rules now apply to every call.

| Before | After |
| --- | --- |
| `StartSso::is_passive(value)` | `passive(value)` |
| `StartSso::assertion_consumer_service_index(index)` | `StartSso::acs_index(index)` |
| `StartSso::apply_web_browser_sso_generation_rules()`, `RespondSso::apply_web_browser_sso_generation_rules()` | Remove the call. All bindings enforce the producer rules. |
| `StartSlo::apply_single_logout_generation_rules()`, `RespondSlo::apply_single_logout_generation_rules()` | Remove the call. All bindings enforce the producer rules. |
| `StartSlo::allow_http_single_logout()`, `RespondSlo::allow_http_single_logout()` | Remove the call. See [Send logout and name identifier management messages to a published https endpoint](logout-and-nim-https-endpoint.md) |
| `allow_http_name_id_management()` on `StartNameIdManagement`, `ReceiveNameIdManagement`, or `RespondNameIdManagement` | Remove the call. See [Send logout and name identifier management messages to a published https endpoint](logout-and-nim-https-endpoint.md) |

The getters use the same names. `AuthnRequest::acs_index()` is unchanged, and
`AuthnRequest::is_passive()` is renamed `passive()`, as
[Read audiences per restriction and call the renamed accessors](sso-results-and-identities.md#read-audiences-per-restriction-and-call-the-renamed-accessors)
shows.

The `SamlError::ProtocolProfile` that an `http` peer endpoint returns under
`require_https()` names `require_https` in its message. Match the variant, not
the message.

**Upgrade:** replace or remove each call as shown in the table.

## Generate SSO and Single Logout messages

**Affects:** callers that start or respond to SSO or Single Logout.

**Before:** callers opted in to the generation rules on individual messages and
could select unsigned logout requests.

**Now:** a transient AuthnRequest omits `AllowCreate`. Each successful browser
SSO response includes an `AuthnStatement` and includes a session index when the
IdP advertises Single Logout. The IdP returns `SamlError::Invalid` if the
assertion fails an exact `RequestedAuthnContext`, omits or changes a required
`SPNameQualifier`, or fails the strong match for a requested subject identifier. The authentication
context defaults to the `unspecified` class.

Both roles [borrow the logout subject](logout-validation-replay.md#borrow-the-logout-subject)
and sign logout requests. An SP returns `SamlError::ProtocolProfile` if
it starts logout without a session index. If your
configuration uses custom XML, see how to
[replace logout templates with typed operations](config.md#replace-logout-templates-with-typed-operations).

**Upgrade:** remove the producer-rule setters, `StartSlo::signing` and the
`LogoutSigning` import. Supply signing credentials and enable a document-crypto
provider. Pass the actual authentication context with
`SsoAssertion::authn_context` and the authentication instant when known.
Issue a failure response when the request cannot be satisfied. Use the session
from SSO to start logout and publish HTTPS endpoints for browser logout.

```rust
use saml_rs::{IdpDescriptor, ServiceProvider, SsoSession, StartSlo};

fn start(
    sp: &ServiceProvider,
    idp: &IdpDescriptor,
    session: &SsoSession,
) -> Result<(), Box<dyn std::error::Error>> {
    let subject = session.logout_subject().ok_or("missing logout subject")?;
    let started = sp.start_slo(idp, &subject, StartSlo::post())?;
    Ok(())
}
```

## Build name identifier management options with `new`

**Affects:** callers of `StartNameIdManagement::redirect()`,
`ReceiveNameIdManagement::redirect()`, or `RespondNameIdManagement::redirect()`.

**Before:** the constructors were named for HTTP-Redirect, the only binding
that took these options.

**Now:** each type has `new()` and a `Default` that agrees with it, with the
defaults `redirect()` had. The one exception is the response status:
`RespondNameIdManagement` no longer sets it, as
[Pass the response status to `respond_slo` and `respond_name_id_management_redirect`](#pass-the-response-status-to-respond_slo-and-respond_name_id_management_redirect)
shows. These options apply only to HTTP-Redirect.

**Upgrade:** replace `::redirect()` with `::new()`.

Before:

```rust,ignore
let started = sp.start_name_id_management_redirect(
	&idp,
	&name_id,
	&NameIdChange::NewId("alias-42".into()),
	StartNameIdManagement::redirect(),
)?;
```

After:

```rust
use saml_rs::{IdpDescriptor, NameId, NameIdChange, ServiceProvider, StartNameIdManagement};

fn run(sp: ServiceProvider, idp: IdpDescriptor, name_id: NameId) -> Result<(), saml_rs::SamlError> {
	let started = sp.start_name_id_management_redirect(
		&idp,
		&name_id,
		&NameIdChange::NewId("alias-42".into()),
		StartNameIdManagement::new(),
	)?;
	Ok(())
}
```

## Pass the encryption policy directly over SOAP

If you use 0.8, keep the fourth argument of `start_name_id_management` and
the explicit `SoapChannel` that follows it. The signature is unchanged.

<details>
<summary>Upgrading from a development revision that accepted StartNameIdManagement over SOAP</summary>

Passing HTTP-Redirect options to SOAP no longer compiles. In
`idp.start_name_id_management(sp, current, change, options, channel)?`,
replace `options` with the corresponding `IdentifierEncryptionPolicy` variant.
The table uses `use IdentifierEncryptionPolicy::{EncryptIdentifiers, PlaintextIdentifiers};`.

| Before | After |
| --- | --- |
| `StartNameIdManagement::new()` | `PlaintextIdentifiers` |
| `StartNameIdManagement::default()` | `PlaintextIdentifiers` |
| `StartNameIdManagement::new().identifier_encryption(PlaintextIdentifiers)` | `PlaintextIdentifiers` |
| `StartNameIdManagement::new().identifier_encryption(EncryptIdentifiers)` | `EncryptIdentifiers` |
| `StartNameIdManagement::new().require_https()` | `PlaintextIdentifiers` |

The same replacements apply to `NameIdChange::NewId` and `NameIdChange::Terminate`.
If you set a policy, keep it even when you also called `require_https()`.
That option only controls HTTP-Redirect endpoint selection. Enforce HTTPS
in your SOAP client.

If you choose the binding at runtime, share the policy. Build options only
for HTTP-Redirect. Reject a configured `RelayState` before starting SOAP,
even when the value is empty. This preserves the previous error.

Before (development revision):

```rust,ignore
    let mut options = StartNameIdManagement::new().identifier_encryption(policy).require_https();
    if let Some(value) = state {
        options = options.relay_state(value);
    }
    if let Some(channel) = soap {
        let _started = idp.start_name_id_management(sp, current, change, options, channel)?;
    } else {
        let _started = idp.start_name_id_management_redirect(sp, current, change, options)?;
    }
```

After:

```rust
use saml_rs::{IdentifierEncryptionPolicy, IdentityProvider, NameId, NameIdChange,
    RelayState, SamlError, SoapChannel, SpDescriptor, StartNameIdManagement};

fn start(
    idp: &IdentityProvider, sp: &SpDescriptor, current: &NameId, change: &NameIdChange,
    policy: IdentifierEncryptionPolicy, state: Option<RelayState>, soap: Option<SoapChannel>,
) -> Result<(), SamlError> {
    if let Some(channel) = soap {
        if state.is_some() {
            return Err(SamlError::ProtocolProfile(
                "the SOAP binding does not carry RelayState".into(),
            ));
        }
        let _started = idp.start_name_id_management(sp, current, change, policy, channel)?;
    } else {
        let mut options = StartNameIdManagement::new()
            .identifier_encryption(policy)
            .require_https();
        if let Some(value) = state {
            options = options.relay_state(value);
        }
        let _started = idp.start_name_id_management_redirect(sp, current, change, options)?;
    }
    Ok(())
}
```

</details>

See [Match `NameIdManagementReceipt`](#match-nameidmanagementreceipt) for
the return type of `receive_name_id_management`.

## Pass the response status to `respond_slo` and `respond_name_id_management_redirect`

**Affects:** callers of `respond_slo` or `respond_name_id_management_redirect`
on `Saml<Sp>` or `Saml<Idp>`.

**Before:** `RespondSlo::status` and `RespondNameIdManagement::status` set the
response status. A response built without the setter reported top-level
`Success`, whether or not the logout or the change had happened.

**Now:** both setters are removed. `respond_slo` and
`respond_name_id_management_redirect` take a `&Status` argument after the
request, and the options keep only delivery choices. There is no default
status, so a call that set none must now pass the outcome. `Status::success()`
is the outcome only when it is true:

- A service provider answering `respond_slo` passes `Status::success()` after
  it invalidates the sessions the request names that the identity provider's
  assertions established.
- An identity provider answering `respond_slo` passes `Status::success()`
  after it ends its own session with the principal. If another session
  participant did not confirm its logout, add
  `SubordinateStatusCode::partial_logout()` with `Status::with_subordinate`.
- A provider answering `respond_name_id_management_redirect` passes
  `Status::success()` after it applies the change. For an identifier it does
  not recognize, it passes `Status::requester()` or `Status::responder()`,
  optionally with `SubordinateStatusCode::unknown_principal()`.

In every other case, pass an error status.

**Upgrade:** move the status from the options to the argument. Where the call
set no status, pass the status that reports what happened.

A logout answered without a status:

Before:

```rust,ignore
let response = idp.respond_slo(&sp, &request, RespondSlo::post())?;
```

After:

```rust
use saml_rs::{IdentityProvider, LogoutRequest, Received, RespondSlo, SpDescriptor, Status};

fn run(
    idp: IdentityProvider,
    sp: SpDescriptor,
    request: Received<LogoutRequest>,
) -> Result<(), saml_rs::SamlError> {
    let response = idp.respond_slo(&sp, &request, &Status::success(), RespondSlo::post())?;
    Ok(())
}
```

A logout answered with an error status:

Before:

```rust,ignore
let response = sp.respond_slo(
	&idp,
	&request,
	RespondSlo::redirect().status(Status::responder()),
)?;
```

After:

```rust
use saml_rs::{IdpDescriptor, LogoutRequest, Received, RespondSlo, ServiceProvider, Status};

fn run(
    sp: ServiceProvider,
    idp: IdpDescriptor,
    request: Received<LogoutRequest>,
) -> Result<(), saml_rs::SamlError> {
    let response = sp.respond_slo(&idp, &request, &Status::responder(), RespondSlo::redirect())?;
    Ok(())
}
```

Name identifier management over HTTP-Redirect. The 0.8 options were built
with `RespondNameIdManagement::redirect()`, which is now
`RespondNameIdManagement::new()`, as
[Build name identifier management options with `new`](#build-name-identifier-management-options-with-new)
shows:

Before:

```rust,ignore
let response = sp.respond_name_id_management_redirect(
	&idp,
	&request,
	RespondNameIdManagement::redirect(),
)?;
```

After:

```rust,ignore
let status = if !recognizes(request.message().name_id()) {
	Status::requester().with_subordinate(SubordinateStatusCode::unknown_principal())
} else if apply(request.message().change()).is_ok() {
	Status::success()
} else {
	Status::responder()
};
let response = sp.respond_name_id_management_redirect(
	&idp,
	&request,
	&status,
	RespondNameIdManagement::new(),
)?;
```

## Match `NameIdManagementReceipt`

**Affects:** callers that name `ReceivedNameIdManagement` or
`ReceivedNameIdManagementRedirect`.

**Before:** the result of `receive_name_id_management` was
`ReceivedNameIdManagement`, one letter away from the options type
`ReceiveNameIdManagement`. Both often appear in the same `use` and `match`.

**Now:** the result types are renamed. The variants `Request` and `Refused`
are unchanged.

| Before | After |
| --- | --- |
| `ReceivedNameIdManagement` | `NameIdManagementReceipt` |
| `ReceivedNameIdManagementRedirect` | `NameIdManagementRedirectReceipt` |

**Upgrade:** rename the type in each `use`, `match`, and signature.

## Build the discovery cookie with `common_domain_cookie`

**Affects:** identity providers that call
`Saml<Idp>::remember_identity_provider`.

**Before:** the method name said it remembered the identity provider, but it
only built the cookie value.

**Now:** the method is `IdentityProvider::common_domain_cookie`, named for the
`CommonDomainCookie` it returns. It takes the same `RememberIdentityProvider`
options and returns the same errors. You still write the cookie.

**Upgrade:** rename the call.

Before:

```rust,ignore
let cookie = idp.remember_identity_provider(RememberIdentityProvider::new(
	"example.org",
	CommonDomainCookieLifetime::Session,
))?;
```

After:

```rust
use saml_rs::{CommonDomainCookieLifetime, IdentityProvider, RememberIdentityProvider};

fn run(idp: IdentityProvider) -> Result<(), saml_rs::SamlError> {
	let cookie = idp.common_domain_cookie(RememberIdentityProvider::new(
		"example.org",
		CommonDomainCookieLifetime::Session,
	))?;
	Ok(())
}
```
