# SAML coverage

See the [feature matrix](../conformance/idp-sp-operational-modes.md#feature-matrix),
[unsupported exchanges](../conformance/idp-sp-operational-modes.md#exchanges-not-implemented),
and [flow records](../conformance/README.md) for details by role and binding.
For browser login, logout, and metadata, see the [integration guides](README.md).

## Assertion retrieval by URI

Use the original SP session to fetch the signed assertion from the IdP.
Retrieval cannot create or renew a session.

### Publish the IdP endpoint

1. Set `SpValidationPolicy::assertion_signatures` to
   `AssertionSignaturePolicy::RequireSigned` and share the SP metadata.
   Use POST or SimpleSign with one individually signed, unencrypted assertion.
   A signature on the response alone leaves `issued_assertion()?` empty.
2. Register one HTTPS URL without a query through
   `IdentityProvider::builder(...).assertion_id_request_service(url)`.
   Publish it only when the endpoint is live.
3. Keep a private store per issuer. Never reuse an ID or overwrite an entry.
   Delete each entry at `entry.not_on_or_after()`, even without login traffic.

### Serve the original XML

Authenticate and authorize the SP over mutual HTTPS before lookup. Return
403 on refusal. Parse the raw query with `AssertionId::from_uri_query` and
look up the signed assertion by ID. Call
`idp.service_provider(&sp).resolve_assertion(&id, entry)?`. Return 404 for
a missing entry or `None`. Send the XML unchanged with `entry.headers()`.

### Verify the download at the SP

Use trusted IdP metadata. Have `get` make one mutually authenticated HTTPS
GET and return the IdP identity authenticated by the channel. Reject redirects
and non-200 responses. Limit download time and size. Keep URLs and bodies
out of logs and caches.

```rust
use saml_rs::{EntityId, IdpDescriptor, ServiceProvider, SsoSession};
use std::error::Error;

fn retrieve(
	sp: &ServiceProvider,
	idp: &IdpDescriptor,
	session: &SsoSession,
	get: impl FnOnce(&str) -> Result<(String, EntityId), Box<dyn Error>>,
) -> Result<String, Box<dyn Error>> {
	let request = sp.identity_provider(idp).start_assertion_retrieval(session)?;
	let (body, authenticated_idp) = get(request.url())?;
	request.finish(&body, &authenticated_idp)?;
	Ok(body)
}
```

`finish` checks the signature and requires the [original standalone
bytes](../conformance/assertion-uri.md#issued-assertions). Reserializing
the XML can change those bytes.
