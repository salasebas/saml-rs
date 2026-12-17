# Internal HTTP-Artifact interoperability checks

On 2026-12-17 UTC, both checks passed with the code from `34ed8f33`.
The default saml-rs build acted as
the identity provider. Both logins skipped the authentication request.

## Local run

The run used Rust and Cargo 1.99.1, Docker 29.8.2, and two disposable
containers with external networking disabled. The local images contained
the same peer scripts and configuration files as the checkout.

| Local image | Image ID prefix | Installed versions |
| --- | --- | --- |
| `saml-rs-shib:3.5.0` | `92577b3a8807` | Shibboleth SP `3.5.0+dfsg-2+deb13u2` |
| `saml-rs-sp:2.5.6` | `dcdb785d3ffb` | SimpleSAMLphp 2.5.6, `simplesamlphp/saml2-legacy` 4.21.4, PHP 8.4.27 |

Run from the repository root with both images and Cargo dependencies
cached locally. The last command skips the image build in the PHP script.

```bash
set -eo pipefail
export CARGO_NET_OFFLINE=true
docker image inspect saml-rs-shib:3.5.0 saml-rs-sp:2.5.6 --format '{{.Id}}'
cargo test --locked --test shibboleth -- --ignored
sed '/^docker build /d' interop/simplesamlphp/run.sh | bash
```

## Shibboleth SP

The [Rust test](../tests/shibboleth.rs) passed once with zero failures.
The [peer](../interop/shibboleth/peer.py) posted the same artifact three
times without cookies. Both SOAP requests reached index 7 at `/selected`.

1. The first login created a session that opened `/private`.
2. Shibboleth rejected the replay before sending another SOAP request.
3. After `shibd` restarted, the same Rust store returned `NotOutstanding`.
   The SOAP reply omitted the login response. Neither retry created a session.

## SimpleSAMLphp SP

The [PHP check](../interop/simplesamlphp/check.php) exited with status 0.
It resolved the redirect artifact at index 0, verified the signatures on
`ArtifactResponse` and `Response` separately, and recovered the expected
subject and `RelayState`. The check used loopback HTTP and pipes to the
[Rust example](../examples/simplesamlphp/main.rs). It did not test TLS,
session creation, or replay.
