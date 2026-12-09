# Pass the authentication time of each SSO assertion

If you run an identity provider, pass the time at which the subject
authenticated as the second argument of `SsoAssertion::new`. It has no
default. In 0.8, `RespondSso::authn_instant` set it, and a response without
that option reported the response `IssueInstant` as its `AuthnInstant`. That
is wrong whenever the login reuses an identity provider session, and a
service provider that limits the age of an authentication then accepts a
login it should refuse.

Pass the time of the login, or the time the reused session authenticated the
user.

Before:

```rust,ignore
let response = idp.respond_sso(
	&sp,
	&request,
	subject,
	RespondSso::post().authn_instant(session.authenticated_at),
)?;
let fresh = idp.respond_sso(&sp, &request, subject, RespondSso::post())?;
```

After:

```rust
# use saml_rs::{AuthnRequest, IdentityProvider, NameId, Received, RespondSso, SpDescriptor, SsoAssertion};
# use std::time::SystemTime;
# struct Session { authenticated_at: SystemTime }
# fn run(idp: IdentityProvider, sp: SpDescriptor, request: Received<AuthnRequest>, name_id: NameId, session: Session) -> Result<(), saml_rs::SamlError> {
let response = idp.respond_sso(
	&sp,
	&request,
	SsoAssertion::new(name_id.clone(), session.authenticated_at),
	RespondSso::post(),
)?;
let fresh = idp.respond_sso(
	&sp,
	&request,
	SsoAssertion::new(name_id, SystemTime::now()),
	RespondSso::post(),
)?;
# Ok(()) }
```

[Answer with an `SsoAssertion` or an `SsoOutcome`](sso-results-and-identities.md#answer-with-an-ssoassertion-or-an-ssooutcome)
covers the rest of the move from `Subject` and the `RespondSso` options.

Issuance returns `SamlError::Invalid` when the time is more than 180 seconds
later than the response `IssueInstant`, both counted in whole seconds, or
before year 1. In 0.8, issuance rejected any time later than the moment the
response was issued, even within the same second.
