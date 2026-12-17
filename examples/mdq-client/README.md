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
