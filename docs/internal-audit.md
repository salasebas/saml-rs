# Internal security audit of selected SAML flows

On 2026-12-17, the project ran an AI-assisted internal audit of the
[security controls](security-controls.md) at
`34ed8f33ded15b796891fd5bb1ccfc12bd18acc5`. The checks used the default
build on macOS arm64 with Rust and Cargo 1.99.1. The
[independent review](security-review.md) remains a proposal.

## Results with live applications

| Peer | Role of saml-rs | Observed result |
| --- | --- | --- |
| Nextcloud 33.0.12 with user_saml 8.6.0 | IdP | The signed login used distinct audience and recipient URLs. The session belonged to the account selected by the mail attribute. |
| [Shibboleth SP 3.5.0](internal-artifacts.md) | IdP | Only the first artifact submission created a session. The Rust store refused reuse after the SP restarted its daemon. |
| [SimpleSAMLphp 2.5.6](internal-artifacts.md) | IdP | The SP verified both response signatures and recovered the subject and RelayState. |
| [Keycloak 26.8.3](internal-logout.md) | SP | Keycloak logged a correlation warning when it received the prior logout reply. The final session state was outside the check. |
| [PySAML2 7.5.5](internal-logout.md) | IdP | Each side accepted a signed SOAP logout reply for its own request. |

The [Nextcloud trial](../examples/axum-idp/README.md#verify-a-nextcloud-session-with-separate-sp-urls)
stopped twice at HTTP 404 after setup. The metadata route became available
without a configuration change. The [script](../examples/axum-idp/check-nextcloud)
with Git blob `3e27c89d228944b570af6547afaa8e326523e8ec` retries that GET up to
ten times. The rerun recovered from four 404 responses and confirmed
`carol.work@example.com` through the session cookie. The library was unchanged.

## Regression evidence

Run from the audit base with the locked dependencies. The last two commands
require Unix and `sqlite3` on `PATH`.

```sh
cargo test --locked -p saml-rs --lib -- signature_reference_shape xsw redirect_inflate_limit assertion_conditions
cargo test --locked -p saml-rs --test metadata_xml_limits --test signature_key_info \
  --test conformance_algorithms --test unsolicited_idp_resolution --test replay_cache \
  --test metadata_validity --test external_sso_post --test keycloak_broker
cargo test --locked -p saml-rs --test external_replay_cache -- shared_sqlite_replay_cache --ignored
cargo test --locked -p saml-rs --test artifact_resolution -- request_artifacts_across_processes --ignored
```

All 131 selected unit tests and 69 integration tests passed. Both SQLite
tests also passed. Count each top-level test once, excluding worker processes.

- The [signature tests](../src/tests/xsw.rs) checked signed coverage and
  rejected duplicate IDs. The other filters covered Redirect expansion,
  assertion conditions, and encrypted assertions.
- [Recorded messages](../interop/README.md) exercised SP decryption key rotation with Keycloak POSTs,
  Shibboleth and SimpleSAMLphp POST signatures, and PySAML2 connection isolation.
- SQLite clients competed for one replay key. Separate processes competed
  for one request artifact. Each check produced a single winner.

## Dependency policy

With cargo-deny 0.20.2 and RustSec database
`79da0be5562ad9d0ef2455b2ec0144c376375db4`, all three configurations passed
the [policy](../deny.toml) for advisories, bans, licenses, and sources.
Warnings covered duplicate versions and unused license rules.
The command uses the current advisory database, so later results can differ.

```sh
for features in crypto-rustcrypto,crypto-legacy-algorithms,crypto-post-quantum,crypto-pkcs11 crypto-aws-lc crypto-fips
do
  cargo deny --locked --no-default-features --features "$features" check || exit 1
done
```

## Limits

The audit sampled existing tests. It did not cover a multi-tenant deployment,
concurrent login across SP replicas, Kellnr, production TLS, fuzzing, or a
full source review. The alternate crypto builds received dependency checks only.
Report suspected vulnerabilities through the [private channel](../SECURITY.md).
