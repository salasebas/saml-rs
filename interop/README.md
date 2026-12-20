# Reproduce interoperability checks

[Run Kellnr locally](kellnr/README.md) to compare SP login with the core
API and the Axum adapter. The trial checks account selection and session
lifetime with a browser and SQLite.

Run commands from the repository root. With Cargo dependencies cached,
run the offline cases with the default features in a checkout or an
extracted crate. Each row names a test target and an optional filter.

```sh
cargo test --offline --locked --test keycloak_broker
cargo test --offline --locked --test python_slo redirect_logout_verifies_the_original_percent_escapes
cargo test --offline --locked --lib opensaml_bearer_assertions_supply_only_the_first_session
```

## What runs in ordinary Rust tests

Keep these captures in [tests/fixtures/interop](../tests/fixtures/interop).
The cost column counts packaged inputs, excluding shared keys and test code.
Follow the peer links to refresh them in a disposable checkout when the
peer version or configuration changes. Fresh IDs and signatures can differ.

| Producer and recipe | Rust target and failure it detects | Packaged inputs |
| --- | --- | --- |
| [crewjam/saml v0.6.3 IdP](../tests/fixtures/PROVENANCE.md#crewjam-assertion-with-aes-256-gcm) | `conformance_algorithms crewjam` checks the NameID and both affiliations after decryption. | One POST |
| [Keycloak 26.8.3 IdP](../tests/fixtures/interop/REPRODUCING.md#keycloak-2683) | `conformance_algorithms keycloak` checks decryption across SP key rotation with SHA-256 and SHA-512 OAEP. | Four POSTs, metadata and an Axum key pair |
| [PySAML2 7.5.4 IdPs](../tests/fixtures/PROVENANCE.md#two-connections-with-pysaml2-754) | `unsolicited_idp_resolution each_connection` rejects the other connection's signer and destination independently. | Two POSTs |
| [ITfoxtec 4.23.1 SP](../tests/fixtures/interop/itfoxtec-4.23.1/README.md) | `metadata_x509data_keys itfoxtec` assigns certificates by use even with swapped key names. | One metadata document |
| [Shibboleth 5.3.0 with OpenSAML 5.3.0 and SimpleSAMLphp 2.5.2 IdPs](../tests/fixtures/interop/POST.md) | `external_sso_post` checks response-only and dual signatures from each IdP and a qualified, encrypted NameID from Shibboleth. | Five POSTs and two metadata documents |
| [OpenSAML 5.2.3 producer and Spring Security 7.2.0 SP](spring/selection.md) | `--lib opensaml_bearer_assertions_supply_only_the_first_session` checks the first role and session index in both orders. | Two POST responses and a clock |
| [python3-saml 1.16.0 signer](python_slo/README.md#lowercase-percent-escapes) | `python_slo redirect_logout_verifies_the_original_percent_escapes` rejects a change in escape case. | One signed query |
| [Keycloak 26.8.3 broker SP](../tests/fixtures/interop/REPRODUCING.md#signed-broker-request-over-http-redirect) | `keycloak_broker` requires the SP signing certificate despite the key ID. | One query and SP metadata |
| [node-saml 5.2.0 SP](node-saml/README.md) | `single_logout_conformance node_saml_redirect` checks both NameID qualifiers and a locally prefixed session index. | One signed query |
| [ruby-saml 1.18.1 SP](ruby-saml/README.md) | `single_logout_conformance ruby_saml_post` checks the session index and response correlation. | Two signed form values and a clock |
| [PySAML2 7.5.5 SP](../tests/fixtures/PROVENANCE.md#pysaml2-755-persistent-name-identifier-change) | `name_id_management sp_initiated_new_id` checks a persistent ID change over trusted SOAP. Use the recipe to parse a fresh Rust reply in Python. | One SOAP request |
| [Sustainsys StubIdP 2.12.0](../tests/fixtures/PROVENANCE.md#sustainsys-stubidp-2120) | `--lib sustainsys_artifact_response` distinguishes the fixed SOAP issuer from the metadata issuer and checks request correlation before SSO. | One SOAP template and its license |

## When to run a peer

Run the [SPID public SP baseline](spid/README.md) with `interop/spid/check`.
It compares the Axum example with the official metadata and login checks.

For a one-time check of a requested NameID and bearer confirmation, see
[ruby-saml over Redirect](ruby-saml/subject.md).

Run these checks from a checkout when changing the relevant Rust output,
peer settings or dependencies. Cargo skips the ignored tests.
The ITfoxtec recipe adds a temporary test. The
Laravel example generates a response only. The peer programs here add
no files to the crate.

| Consumer and commands | What requires a live peer | Setup |
| --- | --- | --- |
| [crewjam/saml v0.6.3 SP and IdP](crewjam/README.md) | Verify signed SimpleSign requests and responses with each peer as sender. | Go 1.25 or later |
| [Persistent NameID handoff](#persistent-nameid-handoff) | Map a shop account over mutual TLS and resolve a shipment at the carrier with xmlsec1. | Python 3.14, OpenSSL, xmllint, xmlsec1 and local schemas |
| [PySAML2 7.5.5 attribute authority](../docs/conformance/attribute-query.md#verify-a-signed-reply) | Send fresh SOAP queries over mutual TLS and verify signed releases, empty success and an error. | uv with Python 3.12, OpenSSL, curl and xmlsec1 |
| [requests-ecp 0.3.2](paos.py) | Run `uv run interop/paos.py`. The client negotiates PAOS over loopback HTTP, forwards both signed messages and returns RelayState. The check verifies the HTTP routes and content types. Expect `Authenticated alice@example.com`. The HTTP host simulates login. Add `--tls` for separate Basic and mutual TLS logins. | uv and Cargo, plus OpenSSL 3 for TLS |
| [Provider SOAP and URI](#provider-soap-and-uri) | Exercise both providers through the public API on a local TLS 1.3 host. | Cargo, Python 3.14 and OpenSSL 3 or later |
| [saml-rs SP with ITfoxtec 4.23.1](itfoxtec/README.md) | Sign both responses for fresh request IDs and compare login with and without a SOAP header. | Docker |
| [SimpleSAMLphp 2.5.6 SP](simplesamlphp/README.md) | Resolve a Rust artifact over SOAP, verify both response signatures independently, and recover RelayState. | Docker |
| [Spring Security 7.2.0 SP](spring/README.md) | Authenticate the encrypted assertion, read the attributes and complete signed Redirect logout with the Rust IdP. | Docker |
| [Shibboleth SP 3.5.0](shibboleth-accounts/README.md) | Compare saved account keys across two SPs and check a separate legacy targeted ID. | Docker |
| [Shibboleth SP 3.5.0](shibboleth/README.md) | Resolve a Rust login artifact at the indexed SOAP service and retry it with and without the SP replay cache. | Docker |
| [Scaler Tech Laravel SAML2 2.7.2 and OneLogin PHP 4.6.0 SP](laravel/README.md) | Observe rejection or loss of format distinctions for repeated names at the ACS. Keep the Rust producer under `examples`. | Docker with Composer |
| [python3-saml 1.16.0 SP and Rust IdP](python_slo/README.md) | Initiate and answer Redirect logout on both sides during signing key overlap and after retirement. | uv with Python 3.14 |
| [PySAML2 7.5.5 SP and Rust IdP](python_slo/README.md#signed-soap-logout-with-pysaml2) | Verify RSA-SHA512 signatures and correlate SOAP logout replies with each peer as initiator. | uv with Python 3.14 and xmlsec1 |
| [Keycloak 26.8.3 IdP](keycloak_slo/README.md) | Check a signed SOAP logout reply against the current request and a previous one. | Docker, jq, curl and Python 3.10+ |

The [Axum SP](../examples/axum-sp/README.md) and [Axum IdP](../examples/axum-idp/README.md)
trials exercise routes and application mapping.
The [Nextcloud trial](../examples/axum-idp/README.md#verify-a-nextcloud-session-with-separate-sp-urls)
checks the URLs in the signed response and the account behind the session.
Keep their setup with those
examples. Cargo already omits the nested packages. The Keycloak copies
let the extracted crate run without either example.

## Provider SOAP and URI

Run from the repository root with `python3` and `openssl` on PATH.

```sh
cargo test --locked --test paos_sso provider_tls -- --ignored --nocapture
```

Expect a pass for both `basic` and `mtls`. The [Rust test](../tests/paos_sso/provider_tls.rs)
passes the endpoint, headers and body to the [Python host](provider_tls.py).
The host connects to loopback without DNS lookup. It verifies the certificate
against the DNS name in the endpoint and sends the request over TLS 1.3.
The server passes authenticated requests to Rust and sends its replies back
over the same connection. Browser delivery stays in memory.

| Exchange | Result checked after transport |
| --- | --- |
| Request artifact at the SP, response artifact at the IdP | The IdP authenticates the original request ID. The SP finishes login as Alice. |
| SOAP logout initiated by each provider | The recipient checks the session and each initiator finishes with correlated Success. |
| SOAP NameID management at the IdP | The IdP accepts a PySAML2 7.5.5 alias change. The test SP checks Success and correlation, then answers an IdP termination with a synthetic response that the IdP validates. |
| URI GET at the IdP | The SP requires an individually signed POST assertion. The IdP resolves the assertion ID query for that SP and the SP verifies the original assertion bytes. |

Each route requires the other provider's credentials. The client sends Basic
on its first request or presents a pinned client certificate in a separate run.
Every route rejects a trusted server with the wrong DNS name and an untrusted
server with the right name. Missing or wrong Basic credentials return 401.
Missing or wrong client certificates return 403, even when the certificate
belongs to another trusted peer. These probes must fail before SAML dispatch.
The Basic run substitutes `SOAPAction: ""` when the header is present.
The mutual TLS run keeps the original value. Bindings §3.2.3 requires the
responder to ignore the value. The client checks the response media type
and cache controls.

The host maps credentials to local descriptors and supplies the authenticated
IdP identity for URI retrieval. For SOAP it attests mutual authentication,
integrity and confidentiality through `SoapChannel`. The crate relies on that
attestation. Only the test SP implements the management counterpart here.
The test uses static local metadata and ephemeral certificates. It does not
verify production trust provisioning, metadata refresh, identifier changes in
an account store, session invalidation or [historical transport requirements](../docs/conformance/idp-sp-operational-modes.md#application-duties).

## Persistent NameID handoff

Install Python 3.14, OpenSSL, xmllint and xmlsec1 1.3.13. Skip the clone
if `scripts/fetch-saml-sources` already fetched python3-saml v1.16.0.

```sh
git clone --depth 1 --branch v1.16.0 https://github.com/SAML-Toolkits/python3-saml.git \
  ~/.cache/saml-rs/implementations/python3-saml@v1.16.0
cargo test --locked --test name_id_mapping -- --ignored
```

The [test](../tests/name_id_mapping.rs) uses temporary certificates and one
[local TLS server](name_id_mapping.py) for both endpoints. xmllint validates
both requests and the successful response. The [status-only refusal](../docs/conformance/name-id-mapping.md#refusals-over-soap)
omits the identifier the schema requires. The carrier uses xmlsec1 with
`--enabled-key-data enc-key,rsa --lax-key-search` to select its local RSA key.

## Add a case

Name the failure that existing Rust tests and Axum trials miss. For inbound
messages, save one canonical input per distinct case and replay it through
the public API. Record the peer version, settings, synthetic key source,
capture time if needed, and refresh command in
[fixture provenance](../tests/fixtures/PROVENANCE.md) or a linked recipe.
Keep a generator here when signing or peer configuration makes manual
reproduction difficult. Keep a live consumer when only that peer can
show the result. Record a one-time observation with its settings when an
existing test already protects the Rust behavior.

Check the package boundary with `cargo package --list --allow-dirty -p saml-rs`.
Compare archive sizes with `wc -c target/package/saml-rs-*.crate` after
`cargo package --allow-dirty --no-verify -p saml-rs`.
