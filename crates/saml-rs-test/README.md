# Test login with an in-process IdP

Add the unpublished crate to your application's test dependencies. Use the
same checkout for `saml-rs` and select your usual crypto provider there.

```toml
[dev-dependencies]
saml-rs-test = { path = "../saml-rs/crates/saml-rs-test" }
```

Trust `saml_rs_test::IDP_CERTIFICATE` only in the test instance. Anyone can
use the fixture key. Keep the application's normal signature, correlation,
and account checks enabled.

Read the SP metadata directly from the test app. Start login and save the
pending cookie. Pass the complete `Location` header to `respond_to_redirect`.
Use the entity IDs and Redirect endpoint configured in the app.

```rust
use saml_rs::{Attribute, Attributes, EntityId, NameId, PostForm, SamlError, SsoAssertion};
use saml_rs_test::TestIdp;
use std::time::SystemTime;

fn login(metadata: &str, location: &str) -> Result<PostForm, SamlError> {
	let mut idp = TestIdp::new(
		"https://idp.test/metadata",
		"https://idp.test/sso",
		EntityId::try_new("https://app.test/metadata")?,
		metadata,
	)?;
	let assertion = SsoAssertion::new(NameId::persistent("b527e1347f2a4c349f17d9b189a541b8")?, SystemTime::now())
		.attributes(Attributes::new([Attribute::text("mail", ["alice@example.test"])]));
	idp.respond_to_redirect(location, assertion)
}
```

The helper checks the exact endpoint and fixed query parameters before it
records the request. For tests of the raw query alone, use `idp.respond(query, assertion)`
without the leading `?`. That call skips the redirect target check.

Send all `form.fields()` as a URL-encoded POST to `form.action()` with the
pending cookie. Check access to a protected route with the session cookie.
For replay, resend the same fields and original pending cookie. For a refusal,
start a fresh login and pass `saml_rs::SsoOutcome::request_denied()` in place
of the assertion.

The [Axum session tests](../saml-rs-axum/examples/session/tests.rs) reuse one
IdP per test. Drop the IdP and router to discard the request cache, pending
logins, and sessions. No server or database needs cleanup.

```sh
cargo test --locked -p saml-rs-axum --example session
```

Both peers use the same SAML implementation. Test against an independent IdP
to check its metadata, signatures, and attribute mapping. Use a real browser
to check cross-site cookies and redirects.
