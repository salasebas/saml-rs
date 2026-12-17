# Internal SOAP logout checks

Both local checks passed on 2026-12-17 with the code from `34ed8f33`.
The host ran macOS 26.7.3 on arm64 with Rust and Cargo 1.99.1 and Python 3.14.10.
Both checks used the default saml-rs build and synthetic credentials.

## Keycloak 26.8.3 as the identity provider

The [Keycloak test](../interop/keycloak_slo/README.md) used Docker 29.8.2
and a disposable realm. Run it from the repository root on an isolated host.
Keycloak listens on loopback port 8080. The temporary SOAP listener binds
to all interfaces on port 18550.

```sh
CARGO_NET_OFFLINE=true NO_PROXY=127.0.0.1,localhost interop/keycloak_slo/run
```

The Rust service provider verified each signed request and matched Alice's
`NameID` and session index. Keycloak logged no warning or error for the
signed `Success` reply to the first request. When the listener sent that
same reply for the second request, Keycloak logged
`Logout response contains wrong 'inResponseTo' value`.
The test checks the warning and does not establish whether the session survived.

## PySAML2 7.5.5 as the service provider

The [Rust test](../tests/python_slo.rs) used uv 0.13.15 and xmlsec1 1.3.13
with OpenSSL. Run it from the repository root with the dependencies cached.

```sh
UV_OFFLINE=1 cargo test --offline --locked --test python_slo signed_soap_logout_with_pysaml2 -- --ignored --exact
```

One test passed. PySAML2 and the Rust identity provider each initiated
logout and accepted a signed `Success` reply for their own request.
The peers used RSA-SHA512 and exchanged SOAP envelopes over pipes.
The [Python peer](../interop/python_slo/soap.py) registered the Rust XML
namespace prefixes before parsing. The run did not cover default prefix handling.

## Limits

Neither check exercised login response validation, a replay cache, or
transport authentication. No blockers remained.
