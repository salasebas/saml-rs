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

```sh
cargo test -p mdq-client tenant_rotation
```

The [trial](src/tests/rotation.rs) runs Alpha and Beta locally without
Keycloak. The [two-tenant SP](../axum-sp/README.md#sign-in-to-two-tenants-in-one-browser)
loads metadata at startup. The trial refreshes it in memory without
restarting the SP. Each tenant trusts its own metadata publisher.

| What changes in Alpha | What the SP does |
| --- | --- |
| The IdP adds a second signing key (E68) | Accepts either key, even for pending logins. |
| The IdP removes the old key | Rejects old signatures. |
| The [role](src/tests/alpha.xml) shortens the entity’s deadlines (E76) | Refreshes at 60 seconds and stops at 120, instead of 300 and 600. |
| Refresh fails (E94) | Rejects foreign, wrongly signed or altered metadata. Login still works after HTTP 503 at 119 seconds. At 120, only Beta works. |

Use HTTPS outside the loopback test. With the trial’s types, configure
one writer per tenant and verify publisher pins out of band.

```rust,ignore
let client = client_builder().https_only(true).build()?;
let mut alpha = Publisher::new(base, ALPHA, &pins)?;
alpha.refresh(&client, SystemTime::now).await?;
let current = alpha.tenant.current(sp.now())?;
let started = sp.identity_provider(&current.idp).login().post()?;
```

Refresh at `current.refresh`. The writer replaces the verified descriptor
and deadlines together. On failure, retry without extending `validUntil`.
Read `current(sp.now())` again before `finish_sso`.

- **IdP signing.** Publish both keys before switching. Retire the old key
  after pending responses arrive.
- **Publisher pins.** Rebuild the resolver with both pins. After cutover,
  rebuild with only the new pin and verify fresh metadata.
- **Compromise.** Disable the tenant, discard affected metadata and pending
  logins, and review sessions. Skip overlap. Block the compromised key
  before resuming with fresh metadata. The trial cannot prevent an older,
  still-valid document from restoring that key.
- **SP decryption.** Keep the old private key until peers stop encrypting
  to its certificate.
