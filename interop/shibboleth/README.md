# Resolve a Rust login artifact with Shibboleth SP

Run these commands from the repository root with Docker and Cargo.

```sh
docker build -t saml-rs-shib:3.5.0 interop/shibboleth
cargo test --locked --test shibboleth -- --ignored
```

Expect two SOAP requests to `/selected` and one passing test.
The image pins Debian's Shibboleth SP packages to `3.5.0+dfsg-2+deb13u2`.
Rebuild it after editing the peer. The container runs with loopback only.
OpenSSL creates separate one-day RSA keys for the SP and IdP on each run.

[Logius documents this exchange for DigiD](https://www.logius.nl/onze-dienstverlening/toegang/digid/documentatie/koppelvlakspecificatie-digid-saml-authenticatie)
in steps 6 and 7. This check uses IdP-initiated login to isolate
[Shibboleth's HTTP-Artifact consumer](https://shibboleth.atlassian.net/wiki/spaces/SP3/pages/2067400007/ProtocolsAndInterfaces).
The Rust round trips and Axum examples do not exercise that consumer.

## Service configuration

The [Rust IdP](../../tests/shibboleth.rs) publishes SOAP index 0 at
`https://localhost:8443/first` and index 7 at
`https://localhost:8443/selected`, in that order. It issues one artifact
for index 7 with a 120-second lifetime.
[ArtifactResolver.cpp lines 155–185](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/shibsp/binding/impl/ArtifactResolver.cpp#L155)
restrict resolution to the matching index when present.

[Shibboleth](shibboleth2.xml) loads the generated metadata and accepts
`SAMLart` at `https://localhost/Shibboleth.sso/SAML2/Artifact`.
The [SOAP listener](peer.py) requires the SP client certificate and
passes each envelope unchanged to Rust over Docker's standard streams.
[Apache](apache.conf) requires a session for `/private`.

## Observed results

Each POST starts without cookies and carries the same artifact.

1. Shibboleth called index 7. The returned response named
   `alice@example.com`. The session cookie opened `/private`.
2. Shibboleth rejected the replay before sending another SOAP request.
3. Restarting only `shibd` cleared its in-memory replay cache. Shibboleth
   called index 7 again. The same Rust store reported `NotOutstanding`.
   The SOAP reply contained no login response. Neither retry issued a session.
