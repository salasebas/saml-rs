# Scope for an independent security review

saml-rs has had no external security audit. This proposal covers the default
build of `saml-rs` at `6a2cbb327fbd3500ea6203da9b485bb2064dca71`.
Use the [security controls](security-controls.md) at that revision for the
SP and IdP operations, bindings, policy choices, and regression tests.

## Threat model

Assume an attacker can supply browser and SOAP messages, replace downloaded
metadata, and replay captured traffic across endpoints. A configured peer
may hold a valid key for one tenant. Protect the identity and session of
each tenant, confidential attributes, signing authority, and service availability.

Start with trusted local routing, peer pins, a reliable clock, and accurate
transport settings. Treat a compromised signing key as a separate incident.
A fresh signature can pass verification until every verifier withdraws trust.

## Review boundaries

Trace each receipt path in the matrix from input to the application decision.
Use the [module map](module-map.md) to locate the checks.

| Area | Questions for the reviewer |
| --- | --- |
| XML and bindings | Where do HTTP limits end and DEFLATE and XML limits begin? Do quick-xml and the uppsala DOM agree on the element consumed? Check DOCTYPE rejection and escaping in generated XML and HTML. |
| Signatures and encryption | Does the application consume only the authenticated data? Check detached signatures, reference selection, wrapping, and the order of verification and decryption. Compare default CBC and RSA-v1.5 restrictions with explicit policy choices. |
| Peer selection | Compare a preselected peer with issuer lookup. Trace metadata publisher trust, entity and role selection, expiry, endpoint, audience, and request correlation. Check unsigned login requests with and without a signature requirement. |
| Tenant isolation | In a local harness, configure two tenants with distinct peers and endpoints. Confirm valid logins for each. Swap the tenant route and pending state separately. Check that neither case creates a session for the other tenant. Repeat with a shared IdP and distinct SP audiences. |
| Replay | Compare the matrix defaults with `ReplayPolicy::RequireCache`. Submit the same valid unsolicited login POST concurrently to two SP replicas that share a replay cache. Expect one session and one `SamlError::ReplayDetected`. Check single use of artifacts separately. |
| Key lifecycle | Exercise overlapping signing keys, then remove the old key from pins, metadata, and caches. Check fresh messages from both keys on every replica. Only the replacement should work. Include external signer access revocation. |

Review how saml-rs selects inputs, keys, algorithms, and results for
bergshamra, which handles XML signatures, canonicalization, and encryption.
Inspect the application contracts for TLS, browser state, peer lookup,
shared storage, and private key access. The proposed scope excludes
dependency internals, deployed infrastructure, and hardware security modules.

The [default features](../Cargo.toml) include RustCrypto, legacy algorithms,
post-quantum support, and PKCS#11. Feature availability alone says nothing
about which algorithms policy accepts. Alternate builds, including AWS-LC,
FIPS, and `serde`, need separate evidence.

## Reproduce the baseline

Use a fresh clone with Rust and Cargo 1.99.1. Run from the repository root.

```sh
git switch --detach 6a2cbb327fbd3500ea6203da9b485bb2064dca71
git rev-parse HEAD
rustc -Vv
cargo -V
cargo tree --locked -p saml-rs -e features
cargo test --locked -p saml-rs --lib signature_reference_shape
cargo test --locked -p saml-rs --test metadata_xml_limits --test signature_key_info \
  --test conformance_algorithms --test unsolicited_idp_resolution \
  --test replay_cache --test metadata_validity
```

Save the revision, toolchain, host, feature tree, and test output together.
Expect each suite to run at least one test with no failures. The tests
sample the matrix. The concurrent in-memory cache tests use threads in one process.

On Unix, run both shared storage tests with `sqlite3` on `PATH`.
Cargo skips them by default. The artifact test builds only on Unix.

```sh
cargo test --locked -p saml-rs --test external_replay_cache -- shared_sqlite_replay_cache --ignored
cargo test --locked -p saml-rs --test artifact_resolution -- request_artifacts_across_processes --ignored
```

The [cache test](../tests/external_replay_cache.rs) checks that only one
client can claim a key and the other reports `SamlError::ReplayDetected`.
The [artifact test](../tests/artifact_resolution/request/sqlite.rs) checks
that only one process can redeem a request artifact. Record the tenant and
SP replica exercises separately as pending until run.

## Approval and disclosure

Before arranging a review or spending money, obtain maintainer approval
for the revision, scope, reviewer, and budget. Include time for the initial
review, private reporting, remediation, and independent retesting. Record
the funding source and any shortfall. No budget is assumed.

Choose reviewers who did not implement the work under review. Require them
to disclose financial and organizational conflicts and retain control of
their conclusions.

Use the [private reporting process](../SECURITY.md) for suspected vulnerabilities.
Keep each reproduction, affected configuration, impact, owner, fix revision,
and regression test private until coordinated disclosure. Have the reviewer
rerun the reproduction on the fix and record the date, revision, and outcome.

After coordinated disclosure, publish only a maintainer-approved report or
summary. Identify the reviewer, review dates, revisions, configurations,
limitations, and retest status, including unresolved work. Keep the
[README](../README.md) audit statement until an independent review occurs.
