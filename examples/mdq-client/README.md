# Fetch signed IdP metadata over HTTPS

Get the MDQ base URL and metadata signing certificate from your federation.
Verify the certificate fingerprint through an independent trusted channel.
Use the federation’s MDQ signing certificate, which can differ from its
aggregate signing certificate and the HTTPS server certificate.

From the workspace root, replace the sample values with your configuration.

```sh
cargo run -p mdq-client -- https://mdq.example.org \
  https://idp.example.org/metadata /path/to/mdq-signer.pem
```

Pass the original entity ID. [The client](src/main.rs) asks the same
resolver twice. Expect `Fetched IdP` followed by `Cached IdP` while the
entry is fresh. With `cacheDuration="PT0S"`, both lookups fetch and use
the signed descriptor immediately. The resolver requires a matching ID,
a signature from the configured signer and a root `validUntil` within
14 days of retrieval. Adjust that limit to your federation’s policy.

The example sends at most two sequential GETs. It disables redirects and
retries, allows three seconds to connect and ten seconds for the whole
request, and accepts only HTTP 200 with up to 1 MiB of UTF-8 XML.
A failed lookup ends the program. Run `cargo test -p mdq-client` to
exercise the HTTP exchange locally without federation credentials.

In a service, keep the base URL and pins under operator control. Limit
concurrent requests, lookup rate and the number of retained resolvers
before accepting peer IDs from messages. Replace resolvers when pins
change. See the [MDQ trust rules](../../docs/conformance/metadata-and-replay.md#metadata-query-protocol).

## Rotate one tenant’s IdP signing key

Run the [rotation trial](src/tests/rotation.rs) from the workspace root.

```sh
cargo test -p mdq-client tenant_rotation
```

It uses the Alpha and Beta realm IDs from the [two-tenant SP](../axum-sp/README.md#sign-in-to-two-tenants-in-one-browser).
Local IdPs sign real POST responses. A test server serves signed metadata
over HTTP on an ephemeral loopback port. The realm IDs are identifiers.
The trial never contacts Keycloak or starts a browser.

The two-tenant SP loads each descriptor once at startup. In the trial,
each tenant has one refresh writer and its own publisher pin. Keep the
tenant selection tied to the configured host. Give the writer an HTTPS
client in a service. The following excerpt uses the trial’s types.

```rust,ignore
let client = client_builder().https_only(true).build()?;
let mut alpha = Publisher::new(base, ALPHA, &pins)?;
alpha.refresh(&client, SystemTime::now).await?;
let reader = alpha.tenant.clone();
let current = reader.current(sp.now())?;
let started = sp.start_sso(&current.idp, StartSso::post())?;
```

Schedule the next fetch for `current.refresh`. The writer downloads and
verifies the replacement before taking the write lock. It publishes the
descriptor and both deadlines together. Read again at the ACS before
`finish_sso` so a pending request uses the current keys. Keep pending
requests, replay records and sessions separate from the descriptor.
The trial keeps state in memory.

| Stage | What the SP accepts |
| --- | --- |
| Alpha publishes its old key | A response signed with the old key |
| Alpha adds the next signing certificate (E68) | Either key, including a new signature for a request started before the update |
| Alpha removes the old key | Only the new key, even for a request started during overlap |
| Refresh fails | The last verified copy until its effective expiry |
| Alpha expires | No new Alpha login. Beta still completes SSO. |

The [signed Alpha document](src/tests/alpha.xml) starts the trial’s final
stage at 00:00 UTC on 1 January 2030. Its role shortens the entity’s
five-minute cache duration to one minute and its ten-minute validity
to two minutes (E76). At 60 seconds the resolver needs a refresh.
A foreign entity signed by Alpha’s publisher, Alpha signed by Beta’s
publisher and altered XML all leave the application copy unchanged.
After HTTP 503 at 119 seconds, login still works. At 120 seconds the
same document fails import and the reader refuses it (E94).
See [metadata validity](../../docs/conformance/metadata-and-replay.md#metadata-validity).

Retry failures with bounded backoff and alert before expiry. Never reset
the retrieval time on failure. The writer rejects immediate-use documents
such as `PT0S` for storage. The basic client can use them once.

For planned rotation, wait for SPs to import both keys before switching
signers. Allow in-flight responses to drain before removing the old key.
For compromise, disable the affected tenant immediately, discard its
snapshot and pending logins, and review sessions. Require a trusted fresh
copy without the compromised key before resuming. Block reintroduction
of that key locally. A still-valid older signed document can otherwise
restore it. The trial has no rollback protection.

Verify publisher pins out of band. For a planned publisher change, build
a new resolver with both pins, verify a fresh copy, then repeat with only
the new pin after cutover. For compromise, skip overlap and discard all
copies trusted through the compromised pin. Never derive pins from the
download. SP decryption uses separate local private keys. Keep those
until peers stop encrypting to their old certificates.
